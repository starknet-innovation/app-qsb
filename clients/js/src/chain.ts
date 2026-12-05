import { equalBytes, fromHex, toHex } from "./tx.js";

/** A trusted, current mainnet view of an outpoint. Transaction IDs use display order. */
export interface ChainReader {
  network(): Promise<string>;
  /**
   * Return one current chain-and-mempool view. Return null if absent or spent,
   * including a mempool spend; throw if status is unknown. Do not use a
   * chainstate-only lookup or a cached UTXO result. Coinbase status must be accurate.
   */
  unspentOutput(txid: string, vout: number): Promise<{ confirmations: number; coinbase: boolean; script: Uint8Array; amount: bigint } | null>;
}

/** Check the funding outpoint before asking the device to disclose anything. */
export async function assertConfirmedUnspentFunding(
  chain: ChainReader | undefined,
  txidInternal: Uint8Array,
  vout: number,
  script: Uint8Array,
  amount: bigint,
): Promise<void> {
  const txid = toHex(Uint8Array.from(txidInternal).reverse());
  const expectedScript = Uint8Array.from(script);
  const expectedVout = vout;
  const expectedAmount = amount;
  if (!chain || typeof chain.network !== "function" || typeof chain.unspentOutput !== "function")
    throw new Error("A chain reader is required before withdrawal disclosure.");
  if (await chain.network() !== "main") throw new Error("Withdrawal funding must be checked on mainnet.");
  const out = await chain.unspentOutput(txid, expectedVout);
  if (!out || !Number.isInteger(out.confirmations) || out.confirmations < 1 ||
      typeof out.coinbase !== "boolean" || (out.coinbase && out.confirmations < 100) ||
      out.amount !== expectedAmount || !(out.script instanceof Uint8Array) || !equalBytes(out.script, expectedScript))
    throw new Error("The funding outpoint is not a confirmed, unspent output with the expected script and amount.");
}

/** Adapt an authenticated Bitcoin Core RPC caller to ChainReader. The caller owns RPC credentials. */
export function bitcoinCoreChain(call: (method: string, params: unknown[]) => Promise<unknown>): ChainReader {
  return {
    async network() {
      const info = await call("getblockchaininfo", []) as Record<string, unknown> | null;
      if (!info || info.initialblockdownload !== false ||
          !Number.isInteger(info.blocks) || !Number.isInteger(info.headers) || info.blocks !== info.headers)
        throw new Error("Bitcoin Core is not synchronized.");
      return info.chain as string;
    },
    async unspentOutput(txid, vout) {
      const out = await call("gettxout", [txid, vout, true]) as Record<string, unknown> | null;
      if (out === null) return null;
      const sats = typeof out?.value === "number" ? Math.round(out.value * 100_000_000) : NaN;
      if (!out || typeof out !== "object" || !Number.isInteger(out.confirmations) ||
          typeof out.coinbase !== "boolean" ||
          !Number.isSafeInteger(sats) || sats < 0 || sats > 21_000_000 * 100_000_000 ||
          sats / 100_000_000 !== out.value ||
          !out.scriptPubKey || typeof out.scriptPubKey !== "object" ||
          typeof (out.scriptPubKey as Record<string, unknown>).hex !== "string")
        throw new Error("Bitcoin Core returned an invalid funding output.");
      return {
        confirmations: out.confirmations as number,
        coinbase: out.coinbase as boolean,
        amount: BigInt(sats),
        script: fromHex((out.scriptPubKey as { hex: string }).hex),
      };
    },
  };
}
