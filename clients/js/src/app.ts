import {
  COMMITMENTS,
  MENU_WIDTHS,
  SCRIPT_LEN,
  checkRequest,
  disclosureDigest,
  parseRecord,
  parseReveal,
  vaultScript,
  verifyDisclosure,
  withdrawalTx,
  type DisclosureRequest,
  type DisclosureResponse,
  type StateSummary,
  type VaultRecord,
} from "./pqb.js";
import { concat, equalBytes, parseTx, serializeOutputs, stripWitness, txidInternal, u32be, u32le, type TxOutput } from "./tx.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { assertConfirmedUnspentFunding, type ChainReader } from "./chain.js";

/** APDU class and instructions; see docs/apdu.md. */
export const CLA = 0xe0;
export const INS = {
  GET_VERSION: 0x03,
  GET_APP_NAME: 0x04,
  GET_CAPABILITIES: 0x05,
  GET_COMMITMENTS: 0x10,
  GET_VAULT: 0x11,
  GET_SCRIPT: 0x12,
  GET_DEPOSIT_ADDRESS: 0x13,
  GET_STATE: 0x14,
  PUBLIC_EXPORT: 0x15,
  ALLOCATE: 0x20,
  RETIRE: 0x21,
  SIGN_DEPOSIT: 0x30,
  SIGN_IN: 0x31,
  WITHDRAW: 0x40,
  REVEAL_READ: 0x41,
  MENU_POINTS: 0x42,
} as const;
const DEPOSIT_STEP = { START: 0, INPUT: 1, PREVTX: 2, OUTPUTS: 3, REVIEW: 4, SIGN: 5 } as const;
const WITHDRAW_STEP = { START: 0, PREVTX: 1, OUTPUTS: 2, REVIEW: 3 } as const;
const DEPOSIT_KIND = { sweep: 0x01, refund: 0x02 } as const;
const CHUNK = 255;
/** The longest sign-in challenge the app takes. */
const SIGN_IN_MAX = 512;
const COMMITMENT_CHUNK = 12;
const SCRIPT_CHUNK = 250;
const MENU_POINT_CHUNK = 7;
const SW_OK = 0x9000;
/** The device was showing a status screen and didn't take the command; safe to resend. */
const SW_NOT_ACCEPTED = 0x6901;

/** Status words of docs/apdu.md, by name. */
export const STATUS = {
  REJECTED: 0x6985,
  INVALID_DATA: 0x6a80,
  WRONG_P1P2: 0x6a86,
  WRONG_LENGTH: 0x6a87,
  CONFLICT: 0x6a90,
  NO_DISCLOSURE: 0x6a91,
  STATE_UNREADABLE: 0x6a93,
  STATE_FORBIDS: 0x6a94,
  NO_HISTORY: 0x6a95,
  NO_ROOM: 0x6a96,
  MENU_POINTS_UNAUTHORIZED: 0x6a97,
  PUBLIC_EXPORT_UNAUTHORIZED: 0x6a98,
  UNKNOWN_INS: 0x6d00,
  WRONG_CLA: 0x6e00,
  OUT_OF_ORDER: 0xb001,
  TX_PARSE: 0xb003,
  PREVTX_MISMATCH: 0xb004,
  NOT_DEPOSIT_ADDRESS: 0xb005,
  NOT_VAULT_SCRIPT: 0xb006,
  UNSUPPORTED_LAYOUT: 0xb007,
  OUTPUT_NOT_ADDRESS: 0xb008,
  BAD_AMOUNT: 0xb009,
  SIGNING_FAILED: 0xb00b,
  KEY_DERIVATION_FAILED: 0xb00c,
} as const;
export type StatusName = keyof typeof STATUS;
const STATUS_NAMES = new Map<number, StatusName>(Object.entries(STATUS).map(([k, v]) => [v, k as StatusName]));

/** The device refused a command; `statusWord` and `status` (its name) are in docs/apdu.md. */
export class PqbStatusError extends Error {
  readonly status: StatusName | "UNKNOWN";
  constructor(readonly statusWord: number) {
    const status = STATUS_NAMES.get(statusWord) ?? "UNKNOWN";
    super(`QSB app refused the command: 0x${statusWord.toString(16).padStart(4, "0")} (${status})`);
    this.status = status;
  }
}

/** What the app needs from a transport; any `@ledgerhq/hw-transport` instance fits. */
export interface ApduTransport {
  send(cla: number, ins: number, p1: number, p2: number, data?: Buffer): Promise<Buffer>;
}

const statusOf = (error: unknown): number | undefined =>
  typeof error === "object" && error !== null && "statusCode" in error && typeof error.statusCode === "number"
    ? error.statusCode
    : undefined;

/** GET_VAULT `status`. */
export const VAULT_STATUS = ["not-allocated", "allocated", "exposed", "retired", "unknown", "reserved", "no-history"] as const;
export type VaultStatus = (typeof VAULT_STATUS)[number];

export type VaultInfo = { root: Uint8Array; scriptHash: Uint8Array; status: VaultStatus; funded: boolean };

/** A withdrawal to disclose for: the vault output's previous transaction and T's fields. */
export type WithdrawRequest = DisclosureRequest & {
  /** The transaction that created the vault output (witnesses are stripped before streaming). */
  prevTx: Uint8Array;
  vout: number;
  version: number;
  sequence: number;
  lockTime: number;
  outputs: TxOutput[];
};

export type WithdrawResult = DisclosureResponse & {
  /** T: the withdrawal with an empty scriptSig. Keep it: a retry must send these exact bytes. */
  transaction: Uint8Array;
  /** B = SHA256(T). */
  binding: Uint8Array;
  /** D, as the device recorded it. */
  digest: Uint8Array;
};

const checkVault = (v: number) => {
  if (!Number.isInteger(v) || v < 0 || v >= 2 ** 31) throw new Error(`Invalid vault index: ${v}`);
};

/** Thin wrapper over the QSB app's APDUs. */
export class PqbApp {
  private publicExportApproved = false;
  private publicExportPending?: Promise<void>;
  private publicExportRevoking?: Promise<void>;
  private publicExportEpoch = 0;
  private publicExportGeneration = 0;
  private legacyPublicReads?: boolean;
  constructor(private readonly transport: ApduTransport) {}

  /** Ask on device to share vault addresses and records for ten minutes. */
  async authorizePublicExport(): Promise<void> {
    if (this.publicExportRevoking) await this.publicExportRevoking;
    if (this.publicExportPending) return await this.publicExportPending;
    this.publicExportApproved = false;
    const epoch = this.publicExportEpoch;
    const pending = this.exchange(INS.PUBLIC_EXPORT, 0).then(() => {
      if (epoch !== this.publicExportEpoch) throw new Error("Vault data export was revoked during approval.");
      this.publicExportApproved = true;
      this.publicExportGeneration++;
    });
    this.publicExportPending = pending;
    try {
      await pending;
    } finally {
      if (this.publicExportPending === pending) this.publicExportPending = undefined;
    }
  }

  /** Immediately close the public vault data export window. */
  async revokePublicExport(): Promise<void> {
    if (this.publicExportRevoking) return await this.publicExportRevoking;
    this.publicExportEpoch++;
    this.publicExportApproved = false;
    const pending = this.publicExportPending;
    const revoking = (async () => {
      try { await pending; } catch { /* Revoke even if the user rejected approval. */ }
      await this.exchange(INS.PUBLIC_EXPORT, 1);
    })();
    this.publicExportRevoking = revoking;
    try {
      await revoking;
    } finally {
      if (this.publicExportRevoking === revoking) this.publicExportRevoking = undefined;
    }
  }

  private async ensurePublicExport(epoch: number): Promise<void> {
    // Probe the new command first. Only QSB 0.3.0 may fall back to its
    // pre-consent recovery reads when PUBLIC_EXPORT is unsupported.
    if (!this.publicExportApproved && !this.legacyPublicReads) {
      try {
        await this.authorizePublicExport();
      } catch (error) {
        if (!(error instanceof PqbStatusError) || error.statusWord !== 0x6d00) throw error;
        const { version, profile } = await this.getVersion();
        if (version !== "0.3.0" || profile !== "PQB-v1") throw error;
        this.legacyPublicReads = true;
      }
    }
    if (epoch !== this.publicExportEpoch) throw new Error("Vault data export was revoked before the read.");
  }

  private async publicRead(ins: number, p1: number, data: Uint8Array = new Uint8Array()): Promise<Uint8Array> {
    const epoch = this.publicExportEpoch;
    await this.ensurePublicExport(epoch);
    if (epoch !== this.publicExportEpoch) throw new Error("Vault data export was revoked before the read.");
    if (this.legacyPublicReads) return this.exchange(ins, p1, data, epoch);
    let generation = this.publicExportGeneration;
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.exchange(ins, p1, data, epoch);
      } catch (error) {
        if (!(error instanceof PqbStatusError) || error.statusWord !== STATUS.PUBLIC_EXPORT_UNAUTHORIZED) throw error;
        if (epoch !== this.publicExportEpoch) throw new Error("Vault data export was revoked before the read.");
        if (attempt >= 2) throw error;
        if (this.publicExportPending) {
          await this.publicExportPending;
        } else if (!this.publicExportApproved || this.publicExportGeneration === generation) {
          this.publicExportApproved = false;
          await this.authorizePublicExport();
        }
        if (epoch !== this.publicExportEpoch) throw new Error("Vault data export was revoked before the read.");
        generation = this.publicExportGeneration;
      }
    }
  }

  /**
   * Send one APDU and return its data, throwing PqbStatusError unless the app
   * answered 0x9000 (whether or not the transport checks). A command sent while
   * a status screen is up is refused with 0x6901 without being processed, so it
   * is resent.
   */
  async exchange(ins: number, p1: number, data: Uint8Array = new Uint8Array(), expectedEpoch?: number): Promise<Uint8Array> {
    const withdrawStart = ins === INS.WITHDRAW && p1 === WITHDRAW_STEP.START;
    for (let attempt = 0; ; attempt++) {
      if (expectedEpoch !== undefined && expectedEpoch !== this.publicExportEpoch)
        throw new Error("Vault data export was revoked before the command.");
      let response: Buffer;
      try {
        response = await this.transport.send(CLA, ins, p1, 0x00, Buffer.from(data));
      } catch (error) {
        const sw = statusOf(error);
        if (sw === SW_NOT_ACCEPTED && !withdrawStart && attempt < 20) {
          await new Promise((r) => setTimeout(r, 250));
          continue;
        }
        if (sw !== undefined) throw new PqbStatusError(sw);
        throw error;
      }
      // The transport can deliver a read response after local revocation has
      // completed. Never expose that response to a caller of a public read.
      if (expectedEpoch !== undefined && expectedEpoch !== this.publicExportEpoch)
        throw new Error("Vault data export was revoked before the command completed.");
      if (response.length < 2) throw new Error("Truncated APDU response.");
      const sw = response.readUInt16BE(response.length - 2);
      if (sw === SW_NOT_ACCEPTED && !withdrawStart && attempt < 20) {
        await new Promise((r) => setTimeout(r, 250));
        continue;
      }
      if (sw !== SW_OK) throw new PqbStatusError(sw);
      return new Uint8Array(response.subarray(0, response.length - 2));
    }
  }

  /** App version and the derivation profile it implements (`PQB-v1`). */
  async getVersion(): Promise<{ version: string; profile: string }> {
    const r = await this.exchange(INS.GET_VERSION, 0);
    if (r.length < 4) throw new Error("Unexpected GET_VERSION response.");
    return { version: `${r[0]}.${r[1]}.${r[2]}`, profile: new TextDecoder().decode(r.subarray(3)) };
  }

  async getAppName(): Promise<string> {
    return new TextDecoder().decode(await this.exchange(INS.GET_APP_NAME, 0));
  }

  /** Firmware feature bits; bit 0 means stored vault identities are verified. */
  async getCapabilities(): Promise<number> {
    const r = await this.exchange(INS.GET_CAPABILITIES, 0);
    if (r.length !== 1) throw new Error("Unexpected GET_CAPABILITIES response.");
    return r[0];
  }

  /** The 154 commitments of vault `v`, in root order. Read-only: not proof the vault is safe to fund. */
  async getCommitments(v: number): Promise<Uint8Array[]> {
    checkVault(v);
    const out: Uint8Array[] = [];
    for (let start = 0; start < COMMITMENTS; start += COMMITMENT_CHUNK) {
      const count = Math.min(COMMITMENT_CHUNK, COMMITMENTS - start);
      const r = await this.publicRead(INS.GET_COMMITMENTS, 0, concat(u32be(v), Uint8Array.of(start, count)));
      if (r.length !== 20 * count) throw new Error("Unexpected GET_COMMITMENTS response.");
      for (let i = 0; i < count; i++) out.push(r.slice(20 * i, 20 * i + 20));
    }
    return out;
  }

  /** Root, script hash and status of vault `v`; with `display`, after the user has seen it on the device. */
  async getVault(v: number, display = false): Promise<VaultInfo> {
    checkVault(v);
    const r = display ? await this.exchange(INS.GET_VAULT, 1, u32be(v)) : await this.publicRead(INS.GET_VAULT, 0, u32be(v));
    if (r.length !== 66 || r[64] >= VAULT_STATUS.length || r[65] > 1) throw new Error("Unexpected GET_VAULT response.");
    return { root: r.slice(0, 32), scriptHash: r.slice(32, 64), status: VAULT_STATUS[r[64]], funded: r[65] === 1 };
  }

  /** The vault's 4,696-byte locking script. */
  async getScript(v: number): Promise<Uint8Array> {
    checkVault(v);
    const parts: Uint8Array[] = [];
    for (let offset = 0; offset < SCRIPT_LEN; offset += SCRIPT_CHUNK) {
      const r = await this.publicRead(INS.GET_SCRIPT, 0, concat(u32be(v), Uint8Array.of(offset >> 8, offset & 0xff)));
      if (r.length !== Math.min(SCRIPT_CHUNK, SCRIPT_LEN - offset)) throw new Error("Unexpected GET_SCRIPT response.");
      parts.push(r);
    }
    return concat(...parts);
  }

  /** The P2WPKH deposit address of vault `v`; with `display`, shown on the device for comparison. */
  async getDepositAddress(v: number, display = false): Promise<{ publicKey: Uint8Array; address: string }> {
    checkVault(v);
    const r = display ? await this.exchange(INS.GET_DEPOSIT_ADDRESS, 1, u32be(v)) : await this.publicRead(INS.GET_DEPOSIT_ADDRESS, 0, u32be(v));
    if (r.length < 34 || r.length !== 34 + r[33]) throw new Error("Unexpected GET_DEPOSIT_ADDRESS response.");
    return { publicKey: r.slice(0, 33), address: new TextDecoder().decode(r.subarray(34)) };
  }

  /** The seed's namespace summary. */
  async getState(): Promise<StateSummary> {
    const r = await this.publicRead(INS.GET_STATE, 0);
    if (r.length !== 23) throw new Error("Unexpected GET_STATE response.");
    const view = new DataView(r.buffer, r.byteOffset, r.byteLength);
    return { walletId: r.slice(0, 16), namespace: r[16], nextV: view.getUint32(17), records: r[21], capacity: r[22] };
  }

  /** The `i`-th record of this seed. */
  async getRecord(i: number): Promise<VaultRecord> {
    if (!Number.isInteger(i) || i < 0 || i > 0xff) throw new Error(`Invalid record index: ${i}`);
    return parseRecord(await this.publicRead(INS.GET_STATE, 1, Uint8Array.of(i)));
  }

  /** All of this seed's records. */
  async getRecords(): Promise<VaultRecord[]> {
    const { records } = await this.getState();
    const out: VaultRecord[] = [];
    for (let i = 0; i < records; i++) out.push(await this.getRecord(i));
    return out;
  }

  /** Reserve the next vault index (the user approves on the device). */
  async allocate(): Promise<{ v: number; root: Uint8Array; scriptHash: Uint8Array }> {
    const r = await this.publicRead(INS.ALLOCATE, 0);
    if (r.length !== 68) throw new Error("Unexpected ALLOCATE response.");
    return { v: new DataView(r.buffer, r.byteOffset).getUint32(0), root: r.slice(4, 36), scriptHash: r.slice(36, 68) };
  }

  /** Retire vault `v` for good (the user approves on the device). */
  async retire(v: number): Promise<void> {
    checkVault(v);
    await this.exchange(INS.RETIRE, 0, u32be(v));
  }

  /** Sign the sweep that funds vault `v`; returns `DER || 0x01` per input. */
  signSweep(v: number, unsignedTx: Uint8Array, previousTxs: Uint8Array[]): Promise<Uint8Array[]> {
    return this.signDeposit("sweep", v, unsignedTx, previousTxs);
  }

  /** Sign a refund from vault `v`'s deposit address; returns `DER || 0x01` per input. */
  signRefund(v: number, unsignedTx: Uint8Array, previousTxs: Uint8Array[]): Promise<Uint8Array[]> {
    return this.signDeposit("refund", v, unsignedTx, previousTxs);
  }

  /**
   * Sign a QSB sign-in challenge (`POST /v1/auth/challenge`) as vault `v`'s
   * deposit address, after the user approves it on the device. The app signs
   * only that template, for that address. Returns the signature
   * (`DER || 0x01`) and the BIP-322 "simple" signature to send to
   * `/v1/auth/verify`: the witness `[signature, deposit public key]`, base64.
   */
  async signIn(v: number, message: string): Promise<{ address: string; signature: Uint8Array; bip322: string }> {
    checkVault(v);
    const bytes = new TextEncoder().encode(message);
    if (bytes.length < 1 || bytes.length > SIGN_IN_MAX) throw new Error(`A sign-in challenge has 1 to ${SIGN_IN_MAX} bytes.`);
    const { version, profile } = await this.getVersion();
    const [major, minor] = version.split(".").map(Number);
    if (profile !== "PQB-v1" || major === 0 && minor < 4)
      throw new Error("SIGN_IN requires QSB app 0.4.0 or newer with PQB-v1 profile.");
    const data = concat(u32be(v), Uint8Array.of(bytes.length >> 8, bytes.length & 0xff), bytes);
    let response: Uint8Array = new Uint8Array();
    for (let i = 0; i < data.length; i += CHUNK) {
      response = await this.exchange(INS.SIGN_IN, i === 0 ? 0x00 : 0x80, data.subarray(i, i + CHUNK));
    }
    if (response.length < 35 || response[0] !== 2 && response[0] !== 3 || response.length < 34 + response[33] + 1)
      throw new Error("Unexpected SIGN_IN response.");
    const publicKey = response.slice(0, 33);
    const address = new TextDecoder().decode(response.subarray(34, 34 + response[33]));
    const signature = response.slice(34 + response[33]);
    checkSignature(signature);
    const witness = concat(Uint8Array.of(2, signature.length), signature, Uint8Array.of(publicKey.length), publicKey);
    return { address, signature, bip322: Buffer.from(witness).toString("base64") };
  }

  /**
   * Stream an unsigned transaction spending vault `v`'s deposit address, wait
   * for the user's approval, then collect one signature per input. Each input's
   * previous transaction is picked from `previousTxs` by txid.
   */
  private async signDeposit(kind: keyof typeof DEPOSIT_KIND, v: number, unsignedTx: Uint8Array, previousTxs: Uint8Array[]): Promise<Uint8Array[]> {
    checkVault(v);
    const tx = parseTx(Uint8Array.from(unsignedTx));
    if (tx.inputs.length < 1 || tx.inputs.length > 8) throw new Error("A deposit transaction has 1 to 8 inputs.");
    if (tx.outputs.length < 1 || tx.outputs.length > (kind === "sweep" ? 1 : 2)) throw new Error(`Too many outputs for a ${kind}.`);
    const known = previousTxs.map((raw) => {
      const stripped = stripWitness(Uint8Array.from(raw));
      return { stripped, txid: txidInternal(stripped) };
    });
    const prevs = tx.inputs.map((input) => {
      const prev = known.find((p) => equalBytes(p.txid, input.txid));
      if (!prev) throw new Error("Missing the previous transaction of an input.");
      return prev.stripped;
    });
    if (kind === "sweep") {
      let capabilities: number;
      try {
        capabilities = await this.getCapabilities();
      } catch (error) {
        if (!(error instanceof PqbStatusError) || error.statusWord !== STATUS.UNKNOWN_INS) throw error;
        capabilities = 0;
      }
      if (!(capabilities & 0x01))
        throw new Error("This QSB app lacks stored vault identity checks; update it before new funding.");
      const vault = await this.getVault(v, true);
      if (vault.status !== "allocated" || vault.funded)
        throw new Error("The vault must be allocated and unfunded before a sweep.");
      const outputScript = tx.outputs[0].script;
      if (outputScript.length !== 34 || outputScript[0] !== 0 || outputScript[1] !== 0x20 ||
          !equalBytes(outputScript.subarray(2), vault.scriptHash))
        throw new Error("The sweep output does not match the displayed vault script hash.");
    }
    const D = DEPOSIT_STEP;
    await this.publicRead(
      INS.SIGN_DEPOSIT,
      D.START,
      concat(Uint8Array.of(DEPOSIT_KIND[kind]), u32be(v), u32le(tx.version), u32le(tx.lockTime), Uint8Array.of(tx.inputs.length, tx.outputs.length)),
    );
    for (const [i, input] of tx.inputs.entries()) {
      await this.exchange(INS.SIGN_DEPOSIT, D.INPUT, concat(input.txid, u32le(input.vout), u32le(input.sequence)));
      await this.stream(INS.SIGN_DEPOSIT, D.PREVTX, prevs[i]);
    }
    await this.stream(INS.SIGN_DEPOSIT, D.OUTPUTS, serializeOutputs(tx.outputs));
    await this.exchange(INS.SIGN_DEPOSIT, D.REVIEW);
    const signatures: Uint8Array[] = [];
    for (let i = 0; i < tx.inputs.length; i++) {
      const signature = await this.exchange(INS.SIGN_DEPOSIT, D.SIGN, Uint8Array.of(i));
      checkSignature(signature);
      signatures.push(signature);
    }
    return signatures;
  }

  /**
   * Disclose vault `v`'s secrets for one withdrawal (the user approves on the
   * device), read them back, and verify every item against `commitments` (the
   * vault's 154, root order, as the host funded it) before returning.
   * Requires a trusted, current mainnet `chain` reader to verify the exact
   * confirmed and unspent funding output before sending WITHDRAW START.
   * Throws DisclosureError if the device's response doesn't verify.
   *
   * The device records the disclosure before releasing anything: keep the
   * returned `transaction` (T): a retry must request these exact bytes again.
   */
  async withdraw(v: number, request: WithdrawRequest, commitments: Uint8Array[], chain: ChainReader): Promise<WithdrawResult> {
    checkVault(v);
    const epoch = this.publicExportEpoch;
    // Nothing supplied by the caller may change while the chain request or APDUs await.
    const pinned: WithdrawRequest = {
      round0: Array.from(request.round0), round1: Array.from(request.round1),
      picks: Array.from(request.picks) as [number, number, number],
      prevTx: Uint8Array.from(request.prevTx), vout: request.vout, version: request.version,
      sequence: request.sequence, lockTime: request.lockTime,
      outputs: request.outputs.map(({ amount, script }) => ({ amount, script: Uint8Array.from(script) })),
    };
    const pinnedCommitments = commitments.map((c) => Uint8Array.from(c));
    checkRequest(pinned);
    if (pinned.outputs.length < 1 || pinned.outputs.length > 4) throw new Error("A withdrawal has 1 to 4 outputs.");
    const prev = stripWitness(pinned.prevTx);
    const prevOut = parseTx(prev).outputs[pinned.vout];
    if (!prevOut || !equalBytes(prevOut.script, vaultScript(pinnedCommitments)))
      throw new Error("The previous transaction's output is not this vault's script.");
    const prevTxid = txidInternal(prev);
    await assertConfirmedUnspentFunding(chain, prevTxid, pinned.vout, prevOut.script, prevOut.amount);
    if (epoch !== this.publicExportEpoch) throw new Error("Vault data export was revoked before withdrawal.");
    const transaction = withdrawalTx({ ...pinned, prevTxid });
    const binding = sha256(transaction);
    const digest = disclosureDigest(pinned, binding);

    const W = WITHDRAW_STEP;
    const start = concat(
        u32be(v),
        u32le(pinned.version),
        prevTxid,
        u32le(pinned.vout),
        u32le(pinned.sequence),
        u32le(pinned.lockTime),
        Uint8Array.of(pinned.outputs.length),
        Uint8Array.from(pinned.round0),
        Uint8Array.from(pinned.round1),
        Uint8Array.from(pinned.picks),
      );
    await this.ensurePublicExport(epoch);
    // Approval may block while the funding outpoint is spent. Read a fresh
    // chain-and-mempool snapshot immediately before the disclosure START.
    await assertConfirmedUnspentFunding(chain, prevTxid, pinned.vout, prevOut.script, prevOut.amount);
    if (epoch !== this.publicExportEpoch) throw new Error("Vault data export was revoked before withdrawal.");
    let generation = this.publicExportGeneration;
    for (let attempt = 0; ; attempt++) {
      try {
        await this.exchange(INS.WITHDRAW, W.START, start, epoch);
        break;
      } catch (error) {
        if (!(error instanceof PqbStatusError) || error.statusWord !== STATUS.PUBLIC_EXPORT_UNAUTHORIZED ||
            this.legacyPublicReads) throw error;
        if (epoch !== this.publicExportEpoch) throw new Error("Vault data export was revoked before withdrawal.");
        if (attempt >= 2) throw error;
        if (this.publicExportPending) {
          await this.publicExportPending;
        } else if (!this.publicExportApproved || this.publicExportGeneration === generation) {
          this.publicExportApproved = false;
          await this.authorizePublicExport();
        }
        await assertConfirmedUnspentFunding(chain, prevTxid, pinned.vout, prevOut.script, prevOut.amount);
        if (epoch !== this.publicExportEpoch) throw new Error("Vault data export was revoked before withdrawal.");
        generation = this.publicExportGeneration;
      }
    }
    await this.stream(INS.WITHDRAW, W.PREVTX, prev);
    await this.stream(INS.WITHDRAW, W.OUTPUTS, serializeOutputs(pinned.outputs));
    await this.exchange(INS.WITHDRAW, W.REVIEW);
    const chunks: Uint8Array[] = [];
    for (let chunk = 0; chunk <= 4; chunk++) chunks.push(await this.exchange(INS.REVEAL_READ, chunk));
    const response = parseReveal(chunks);
    verifyDisclosure(pinnedCommitments, pinned, transaction, response);
    return { ...response, transaction, binding, digest };
  }

  /** Ask the user to authorize exporting vault `v`'s menu points. */
  async authorizeMenuPoints(v: number): Promise<void> {
    checkVault(v);
    await this.exchange(INS.MENU_POINTS, 0, u32be(v));
  }

  /**
   * The stage's menu points (r^-1 * x[i]) * R for every i, R the recovery point
   * of `variant` (add_n << 1 | odd). Private to the solver.
   */
  async getMenuPoints(v: number, stage: 0 | 1 | 2, variant: number): Promise<Uint8Array[]> {
    checkVault(v);
    const width = MENU_WIDTHS[stage];
    if (width === undefined || !Number.isInteger(variant) || variant < 0 || variant > 3) throw new Error("Invalid stage or variant.");
    const out: Uint8Array[] = [];
    for (let start = 0; start < width; start += MENU_POINT_CHUNK) {
      const count = Math.min(MENU_POINT_CHUNK, width - start);
      const r = await this.exchange(INS.MENU_POINTS, 1, concat(u32be(v), Uint8Array.of(stage, variant, start, count)));
      if (r.length !== 33 * count) throw new Error("Unexpected MENU_POINTS response.");
      for (let i = 0; i < count; i++) out.push(r.slice(33 * i, 33 * i + 33));
    }
    return out;
  }

  /**
   * The `r` all menu signatures of `stage` share, which the solver needs with
   * the points (pqb v1: 1 for stage 0, 0x81 for stages 1 and 2). Needs the
   * same authorization as the points.
   */
  async getMenuR(v: number, stage: 0 | 1 | 2): Promise<bigint> {
    checkVault(v);
    if (MENU_WIDTHS[stage] === undefined) throw new Error("Invalid stage.");
    const r = await this.exchange(INS.MENU_POINTS, 2, concat(u32be(v), Uint8Array.of(stage)));
    if (r.length !== 32) throw new Error("Unexpected MENU_POINTS response.");
    let n = 0n;
    for (const b of r) n = (n << 8n) | BigInt(b);
    if (n === 0n) throw new Error("Invalid menu r.");
    return n;
  }

  private async stream(ins: number, p1: number, bytes: Uint8Array) {
    for (let i = 0; i < bytes.length; i += CHUNK) await this.exchange(ins, p1, bytes.subarray(i, i + CHUNK));
  }
}

/** `DER signature || SIGHASH_ALL`, as the app returns it. */
function checkSignature(sig: Uint8Array) {
  if (sig.length < 9 || sig.length > 73 || sig[0] !== 0x30 || sig[1] !== sig.length - 3 || sig[sig.length - 1] !== 0x01)
    throw new Error("Malformed signature from the device.");
}
