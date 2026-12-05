"""pqb vaults held by the QSB Ledger app (pqb_ledger).

A device-held vault must be indistinguishable from the same vault built from its seed: the same
script, the same solver packets, and, given the same grind result, the same scriptSig. These tests
hold the device path to that against FakeDevice (the app's protocol over pqb's own secrets), and,
with $PQB_SPECULOS set to a Speculos API URL running the app, against the real app.
"""
import hashlib
import io
import json
import os
import threading
import time
import unittest
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from pqb import _research  # noqa: F401
import l1run
from pqb import bip85, grind
from pqb.configs import get
from pqb.chain import EsploraChain, NodeChain
from pqb.errors import NotVerified, PqbError, PublicSeed, VaultError
from pqb.lock import Lock
from pqb.spend import Spend
from pqb_ledger import adapter
from pqb_ledger import (DeviceError, PqbDevice, SpeculosTransport, assemble_spend, check_pqb,
                        lock_from_device, solver_stages)
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut

from fake_device import FakeDevice

SEED = bytes(range(32))
DEST = [(90_000, bytes.fromhex('0014' + '42' * 20)), (5_000, bytes.fromhex('5120' + '17' * 32))]


def funding_tx(script, amount=100_000):
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(COutPoint(int('5a' * 32, 16), 3), b'', 0xfffffffd)]
    tx.vout = [CTxOut(1_000, bytes.fromhex('0014' + '01' * 20)), CTxOut(amount, script)]
    return tx


def device(**kw):
    return PqbDevice(FakeDevice({7: SEED}, **kw))


class Chain:
    def __init__(self, tx, network='main', height=100, value=100_000, spent=False,
                 missing=False):
        self.tx = tx
        self._network = network
        self.height = height
        self.value = value
        self.spent = spent
        self.missing = missing

    def network(self):
        return self._network

    def confirmed_unspent_output(self, txid, vout, script):
        assert (txid, vout) == (self.tx.txid_hex, 1)
        if self.missing or self.spent or script != self.tx.vout[1].scriptPubKey:
            return None
        return {'txid': txid, 'vout': vout, 'value': self.value, 'script': script,
                'confirmations': 1 if self.height > 0 else 0}


class TestPinnedPqb(unittest.TestCase):
    def test_the_installed_pqb_is_the_checked_one(self):
        check_pqb()

    def test_another_construction_is_refused(self):
        saved = dict(adapter._checked)
        adapter._checked.clear()
        real = adapter.STRUCTURE_SHA256
        adapter.STRUCTURE_SHA256 = '00' * 32
        try:
            with self.assertRaises(PqbError):
                check_pqb()
        finally:
            adapter.STRUCTURE_SHA256 = real
            adapter._checked.update(saved)


class TestLockFromDevice(unittest.TestCase):
    def test_the_same_lock_as_the_seed_builds(self):
        local = Lock.build(get(), SEED)
        held = lock_from_device(device(), 7)
        self.assertEqual(held.script, local.script)
        self.assertEqual(held.sha256, local.sha256)
        self.assertEqual(held.cosig_hash160, local.cosig_hash160)
        self.assertTrue(held.held_by_device)
        self.assertEqual(held.seed_fingerprint, 'DEVICE-HELD')
        with self.assertRaises(VaultError):
            held.save('/nonexistent')
        # Nothing secret on this side.
        res = held._res
        self.assertIsNone(res['cosig']['d'])
        self.assertTrue(all(w is None for row in res['wit'] for w in row))
        self.assertTrue(all(s is None for m in [res['menu']] + res['rmenu'] for s in m['s']))
        self.assertIsNone(held.seed)
        self.assertNotIn(SEED.hex(), repr(res['manifest']))

    def test_a_script_the_device_did_not_vouch_for_is_refused(self):
        dev = device()
        real = dev.transport.locks[7]
        dev.transport.locks[7] = Lock.build(get(), bytes(32))      # commitments of another seed
        good_vault = dev.vault

        def lying_vault(v, display=False):          # ...vouched for with the real script's hash
            out = good_vault(v, display)
            out['script_sha256'] = hashlib.sha256(real.script).digest()
            return out
        dev.vault = lying_vault
        with self.assertRaises(VaultError):
            lock_from_device(dev, 7)

    def test_only_on_mainnet(self):
        held = lock_from_device(device(), 7)
        held.assert_fundable('main')
        for net in ('regtest', 'testnet4', 'signet'):
            with self.assertRaises(VaultError):
                held.assert_fundable(net)
        with self.assertRaises(PublicSeed):
            Lock.reproduce().assert_fundable('main')

    def test_funding_rechecks_device_state_and_shows_the_vault(self):
        dev = device()
        held = lock_from_device(dev, 7)
        original_vault = dev.vault
        displays = []

        def vault(v, display=False):
            displays.append(display)
            return dict(original_vault(v, display), status='exposed')

        dev.vault = vault
        with self.assertRaisesRegex(VaultError, 'exposed'):
            held.assert_fundable('main')
        self.assertEqual(displays, [True])

        for status, funded in [('not-allocated', False), ('retired', False),
                               ('no-history', False), ('allocated', True)]:
            dev.vault = lambda v, display=False, status=status, funded=funded: dict(
                original_vault(v, display), status=status, funded=funded)
            with self.subTest(status=status, funded=funded), self.assertRaises(VaultError):
                held.assert_fundable('main')

    def test_funding_rejects_older_firmware_without_identity_check(self):
        for bits in (None, 0):
            with self.subTest(capability_bits=bits):
                dev = device(capability_bits=bits)
                held = lock_from_device(dev, 7)
                before = len(dev.transport.log)
                with self.assertRaisesRegex(
                        VaultError, 'lacks stored vault identity checks') as error:
                    held.assert_fundable('main')
                self.assertIn('withdraw any funded vaults', str(error.exception))
                self.assertIn('emergency withdrawal path', str(error.exception))
                self.assertIn('fresh seed or BIP-39 passphrase', str(error.exception))
                self.assertEqual(dev.transport.log[before:], [(0x05, 0)])

    def test_funding_rejects_a_stale_lock_after_device_seed_changes(self):
        dev = device()
        held = lock_from_device(dev, 7)
        original_vault = dev.vault
        dev.vault = lambda v, display=False: dict(
            original_vault(v, display), script_sha256=b'\x00' * 32)
        with self.assertRaisesRegex(VaultError, 'different script'):
            held.assert_fundable('main')


class TestSolverExport(unittest.TestCase):
    def test_same_packets_from_the_devices_points(self):
        dev = device()
        held = lock_from_device(dev, 7)
        with self.assertRaises(DeviceError) as e:
            solver_stages(held)
        self.assertEqual(e.exception.sw, 0x6A97)          # not authorized yet
        dev.authorize_menu_points(7)
        want = grind.stages_from_lock(Lock.build(get(), SEED))
        got = solver_stages(held)
        self.assertEqual([s.menu_r for s in got], [s.menu_r for s in want])
        self.assertEqual([s.menu_points for s in got], [s.menu_points for s in want])
        for budget in (1, 5):
            self.assertEqual(
                [s.menu_points for s in solver_stages(held, menu_point_budget=budget)],
                [s.menu_points for s in grind.stages_from_lock(Lock.build(get(), SEED),
                                                               menu_point_budget=budget)])


class TestDisclosure(unittest.TestCase):
    SEL = [[1, 4, 9, 16, 25, 36, 49, 64], [0, 2, 3, 5, 7, 11, 13, 17, 19]]
    PICK = {'pin': 11, 0: 0, 1: 15}

    def assemble(self, lock, ftx, funding_tx=None):
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        if funding_tx is None:
            return Spend.assemble(lock, funding, DEST, selection=self.SEL, menu_pick=self.PICK,
                                  pin_nonce=123456789)
        return assemble_spend(lock, funding, DEST, funding_tx, chain=Chain(ftx),
                              selection=self.SEL,
                              menu_pick=self.PICK, pin_nonce=123456789)

    def test_chain_gate_refuses_missing_wrong_or_spent_funding_before_withdraw_start(self):
        ftx = funding_tx(Lock.build(get(), SEED).script)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        for chain in (None, Chain(ftx, network='regtest'), Chain(ftx, height=0),
                      Chain(ftx, value=99_999), Chain(ftx, spent=True),
                      Chain(ftx, missing=True)):
            with self.subTest(chain=vars(chain) if chain is not None else None):
                dev = device()
                lock = lock_from_device(dev, 7)
                before = len(dev.transport.log)
                with self.assertRaises(PqbError):
                    assemble_spend(lock, funding, DEST, ftx.serialize(), chain=chain,
                                   selection=self.SEL, menu_pick=self.PICK, pin_nonce=123456789)
                self.assertEqual(dev.transport.log[before:], [])
        wrong = funding_tx(b'\x51')
        dev = device()
        lock = lock_from_device(dev, 7)
        before = len(dev.transport.log)
        with self.assertRaisesRegex(PqbError, 'vault script'):
            assemble_spend(lock, {'txid': wrong.txid_hex, 'vout': 1, 'amount': 100_000},
                           DEST, wrong.serialize(), chain=Chain(wrong), selection=self.SEL,
                           menu_pick=self.PICK, pin_nonce=123456789)
        self.assertEqual(dev.transport.log[before:], [])

        coinbase = funding_tx(Lock.build(get(), SEED).script)
        coinbase.vin = [CTxIn(COutPoint(0, 0xFFFFFFFF), b'\x01\x01', 0xFFFFFFFF)]
        dev = device()
        lock = lock_from_device(dev, 7)
        before = len(dev.transport.log)
        with self.assertRaisesRegex(PqbError, 'coinbase funding is unsupported'):
            assemble_spend(lock, {'txid': coinbase.txid_hex, 'vout': 1, 'amount': 100_000},
                           DEST, coinbase.serialize(), chain=Chain(coinbase),
                           selection=self.SEL, menu_pick=self.PICK, pin_nonce=123456789)
        self.assertEqual(dev.transport.log[before:], [])

    def test_withdraw_rechecks_funding_after_export_consent(self):
        ftx = funding_tx(Lock.build(get(), SEED).script)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        dev = device()
        lock = lock_from_device(dev, 7)
        dev.revoke_public_export()
        chain = Chain(ftx)
        checks = []
        lookup = chain.confirmed_unspent_output

        def checked(*args):
            checks.append(args)
            return lookup(*args)

        chain.confirmed_unspent_output = checked
        exchange = dev.transport.exchange

        def after_consent(apdu):
            response = exchange(apdu)
            if apdu[1:3] == b'\x15\x00':
                chain.spent = True
            return response

        dev.transport.exchange = after_consent
        before = len(dev.transport.log)
        with self.assertRaisesRegex(PqbError, 'confirmed, unspent'):
            assemble_spend(lock, funding, DEST, ftx.serialize(), chain=chain,
                           selection=self.SEL, menu_pick=self.PICK, pin_nonce=123456789)
        self.assertEqual(len(checks), 2)
        self.assertEqual(dev.transport.log[before:], [(0x15, 0)])

    def test_withdraw_rechecks_funding_after_expired_export_renewal(self):
        ftx = funding_tx(Lock.build(get(), SEED).script)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        dev = device()
        lock = lock_from_device(dev, 7)
        dev.revoke_public_export()
        chain = Chain(ftx)
        checks = []
        lookup = chain.confirmed_unspent_output

        def checked(*args):
            checks.append(args)
            return lookup(*args)

        chain.confirmed_unspent_output = checked
        exchange = dev.transport.exchange
        approvals = [0]
        starts = [0]

        def expired_once(apdu):
            if apdu[1:3] == b'\x40\x00' and starts[0] == 0:
                starts[0] += 1
                dev.transport.log.append((0x40, 0))
                return b'\x6a\x98'
            response = exchange(apdu)
            if apdu[1:3] == b'\x15\x00':
                approvals[0] += 1
                if approvals[0] == 2:
                    chain.spent = True
            return response

        dev.transport.exchange = expired_once
        before = len(dev.transport.log)
        with self.assertRaisesRegex(PqbError, 'confirmed, unspent'):
            assemble_spend(lock, funding, DEST, ftx.serialize(), chain=chain,
                           selection=self.SEL, menu_pick=self.PICK, pin_nonce=123456789)
        self.assertEqual(len(checks), 3)
        self.assertEqual(approvals[0], 2)
        self.assertEqual(dev.transport.log[before:], [(0x15, 0), (0x40, 0), (0x15, 0)])

    def test_busy_withdraw_start_is_not_resent_after_funding_changes(self):
        ftx = funding_tx(Lock.build(get(), SEED).script)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        dev = device()
        lock = lock_from_device(dev, 7)
        chain = Chain(ftx)
        exchange = dev.transport.exchange
        starts = []

        def busy_start(apdu):
            if apdu[1:3] == b'\x40\x00':
                starts.append(apdu)
                dev.transport.log.append((0x40, 0))
                chain.spent = True
                return b'\x69\x01'
            return exchange(apdu)

        dev.transport.exchange = busy_start
        with patch('pqb_ledger.device.time.sleep') as sleep:
            with self.assertRaises(DeviceError) as e:
                assemble_spend(lock, funding, DEST, ftx.serialize(), chain=chain,
                               selection=self.SEL, menu_pick=self.PICK, pin_nonce=123456789)
        self.assertEqual(e.exception.sw, 0x6901)
        self.assertEqual(len(starts), 1)
        sleep.assert_not_called()

    def test_direct_withdraw_preflights_before_reading_device_script(self):
        local = Lock.build(get(), SEED)
        ftx = funding_tx(local.script)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        tx = adapter.unsigned_tx(funding, DEST, pin_nonce=123456789)
        dev = device()
        with self.assertRaisesRegex(PqbError, 'confirmed, unspent'):
            dev.withdraw(7, tx, ftx.serialize(), self.SEL[0], self.SEL[1],
                         [11, 0, 15], chain=Chain(ftx, spent=True))
        self.assertEqual(dev.transport.log, [])

    def test_pqb_node_and_esplora_backends_reach_the_gate(self):
        ftx = funding_tx(Lock.build(get(), SEED).script)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        script_hash = hashlib.sha256(ftx.vout[1].scriptPubKey).hexdigest()

        class RpcNode:
            spec = 'mock:main'

            def __init__(self, height=100, spent=False):
                self.height, self.spent = height, spent
                self.calls = []

            def call(self, method, *args):
                self.calls.append((method, args))
                if method == 'getblockchaininfo':
                    return {'chain': 'main'}
                assert method == 'gettxout' and args == (ftx.txid_hex, 1, 'true')
                if self.spent:
                    return None
                return {'confirmations': 1 if self.height > 0 else 0,
                        'coinbase': False, 'value': 0.001,
                        'scriptPubKey': {'hex': ftx.vout[1].scriptPubKey.hex()}}

        def esplora(height=100, spent=False):
            calls = []

            def urlopen(req, timeout):
                path = req.full_url
                calls.append(path)
                if path.endswith('/scripthash/' + script_hash + '/utxo'):
                    result = [] if spent else [{'txid': ftx.txid_hex, 'vout': 1,
                                                'value': 100_000,
                                                'status': {'block_height': height}}]
                else:
                    raise AssertionError('unexpected Esplora request: ' + path)
                return io.BytesIO(json.dumps(result).encode())

            return EsploraChain('https://example.test/api', 'main', urlopen=urlopen), calls

        for backend in ('node', 'esplora'):
            for height, spent, allowed in ((100, False, True), (0, False, False),
                                           (100, True, False)):
                with self.subTest(backend=backend, height=height, spent=spent):
                    if backend == 'node':
                        rpc = RpcNode(height, spent)
                        chain = NodeChain(rpc)
                        calls = rpc.calls
                    else:
                        chain, calls = esplora(height, spent)
                    dev = device()
                    lock = lock_from_device(dev, 7)
                    before = len(dev.transport.log)

                    def run():
                        return assemble_spend(lock, funding, DEST, ftx.serialize(),
                                              chain=chain, selection=self.SEL,
                                              menu_pick=self.PICK, pin_nonce=123456789)
                    if allowed:
                        self.assertTrue(run().raw_hex)
                        self.assertIn((0x40, 0), dev.transport.log[before:])
                    else:
                        with self.assertRaises(PqbError):
                            run()
                        self.assertNotIn((0x40, 0), dev.transport.log[before:])
                    if backend == 'node':
                        self.assertEqual([method for method, _ in calls],
                                         ['getblockchaininfo', 'gettxout']
                                         + (['gettxout'] if allowed else []))
                    else:
                        self.assertEqual(len(calls), 2 if allowed else 1)
                        self.assertIn('/scripthash/' + script_hash + '/utxo', calls[0])

        for changed in ({'value': 0.00099999},
                        {'scriptPubKey': {'hex': '51'}},
                        {'confirmations': 0},
                        {'coinbase': None}):
            class BadNode(RpcNode):
                def call(self, method, *args):
                    result = super().call(method, *args)
                    return dict(result, **changed) if method == 'gettxout' else result

            dev = device()
            lock = lock_from_device(dev, 7)
            before = len(dev.transport.log)
            with self.subTest(core_response=changed), self.assertRaises(PqbError):
                assemble_spend(lock, funding, DEST, ftx.serialize(), chain=NodeChain(BadNode()),
                               selection=self.SEL, menu_pick=self.PICK, pin_nonce=123456789)
            self.assertNotIn((0x40, 0), dev.transport.log[before:])

    def test_same_scriptsig_as_the_seed_builds(self):
        local = Lock.build(get(), SEED)
        ftx = funding_tx(local.script)
        want = self.assemble(local, ftx)
        dev = device()
        got = self.assemble(lock_from_device(dev, 7), ftx, funding_tx=ftx.serialize())
        self.assertEqual(got.raw_hex, want.raw_hex)
        self.assertEqual(got.revealed_secrets, want.revealed_secrets)
        # One disclosure: the exact same request again is a retry, anything else a conflict.
        again = self.assemble(lock_from_device(dev, 7), ftx, funding_tx=ftx.serialize())
        self.assertEqual(again.raw_hex, want.raw_hex)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        with self.assertRaises(DeviceError) as e:
            assemble_spend(lock_from_device(dev, 7), funding, DEST, ftx.serialize(),
                           chain=Chain(ftx),
                           selection=self.SEL, menu_pick=dict(self.PICK, pin=10),
                           pin_nonce=123456789)
        self.assertEqual(e.exception.sw, 0x6A90)

    def test_assembly_uses_one_snapshot_when_chain_reader_mutates_callers(self):
        local = Lock.build(get(), SEED)
        ftx = funding_tx(local.script)
        want = self.assemble(local, ftx)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        outputs = [(90_000, bytearray(DEST[0][1])), DEST[1]]
        selection = [list(row) for row in self.SEL]

        class MutatingChain(Chain):
            def confirmed_unspent_output(self, txid, vout, script):
                result = super().confirmed_unspent_output(txid, vout, script)
                funding.update(txid='00' * 32, vout=0, amount=1)
                outputs[0][1][:] = b'\x51' * len(outputs[0][1])
                outputs[1] = (1, b'\x51')
                selection[0][0] = 0
                selection[1][0] = 1
                return result

        dev = device()
        held = lock_from_device(dev, 7)
        got = assemble_spend(held, funding, outputs, ftx.serialize(),
                             chain=MutatingChain(ftx), selection=selection,
                             menu_pick=self.PICK, pin_nonce=123456789)
        self.assertEqual(got.raw_hex, want.raw_hex)
        self.assertIn((0x40, 0), dev.transport.log)

    def test_concurrent_assemblies_keep_their_own_device_cosignatures(self):
        local = Lock.build(get(), SEED)
        ftx = funding_tx(local.script)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        locks = [lock_from_device(device(), 7) for _ in range(2)]
        original_cosigner = l1run.cosig_sign
        real_fill, real_assemble = adapter._filled, Spend.assemble
        role = threading.local()
        a_entered, b_filled = threading.Event(), threading.Event()
        b_entered, a_done = threading.Event(), threading.Event()
        overlap = []

        def filled(*args):
            result = real_fill(*args)
            if role.name == 'B':
                b_filled.set()
            return result

        def assemble(*args, **kwargs):
            if role.name == 'A':
                a_entered.set()
                try:
                    if not b_filled.wait(5):
                        raise AssertionError('second disclosure did not reach assembly')
                    overlap.append(b_entered.wait(0.2))
                    return real_assemble(*args, **kwargs)
                finally:
                    a_done.set()
            b_entered.set()
            if not a_done.wait(5):
                raise AssertionError('first assembly did not finish')
            return real_assemble(*args, **kwargs)

        def run(name, lock, nonce):
            role.name = name
            return assemble_spend(lock, funding, DEST, ftx.serialize(), chain=Chain(ftx),
                                  selection=self.SEL, menu_pick=self.PICK, pin_nonce=nonce)

        with patch.object(adapter, '_filled', filled), patch.object(Spend, 'assemble', assemble):
            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(run, 'A', locks[0], 123456789)
                self.assertTrue(a_entered.wait(5))
                second = pool.submit(run, 'B', locks[1], 123456790)
                signed_a, signed_b = first.result(timeout=10), second.result(timeout=10)

        self.assertEqual(overlap, [False])
        self.assertNotEqual(signed_a.raw_hex, signed_b.raw_hex)
        self.assertIs(l1run.cosig_sign, original_cosigner)

    def test_direct_withdraw_copies_mutable_request_before_chain_io(self):
        ftx = funding_tx(Lock.build(get(), SEED).script)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        tx = bytearray(adapter.unsigned_tx(funding, DEST, pin_nonce=123456789))
        prev_tx = bytearray(ftx.serialize())
        round0 = list(self.SEL[0])
        round1 = list(self.SEL[1])
        picks = [self.PICK['pin'], self.PICK[0], self.PICK[1]]
        script = bytearray(Lock.build(get(), SEED).script)
        want = device().withdraw(7, bytes(tx), bytes(prev_tx), round0, round1, picks,
                                 chain=Chain(ftx), expected_script=bytes(script))

        class MutatingChain(Chain):
            def confirmed_unspent_output(self, txid, vout, expected_script):
                result = super().confirmed_unspent_output(txid, vout, expected_script)
                tx[:] = b'\x00' * len(tx)
                prev_tx[:] = b'\x00' * len(prev_tx)
                round0[:] = [0] * len(round0)
                round1[:] = [0] * len(round1)
                picks[:] = [0] * len(picks)
                script[:] = b'\x00' * len(script)
                return result

        got = device().withdraw(7, tx, prev_tx, round0, round1, picks,
                                chain=MutatingChain(ftx), expected_script=script)
        self.assertEqual(vars(got), vars(want))

    def test_rejected_on_the_device(self):
        local = Lock.build(get(), SEED)
        ftx = funding_tx(local.script)
        dev = device()
        held = lock_from_device(dev, 7)
        dev.transport.approve = False
        with self.assertRaises(DeviceError) as e:
            self.assemble(held, ftx, funding_tx=ftx.serialize())
        self.assertEqual(e.exception.sw, 0x6985)
        self.assertIn((0x40, 3), dev.transport.log)

    def test_pqbs_own_assembler_has_no_secrets_to_use(self):
        # Without the adapter, pqb's assembler meets an empty lock and cannot spend it.
        held = lock_from_device(device(), 7)
        with self.assertRaises(Exception):
            self.assemble(held, funding_tx(held.script))

    def test_every_released_item_is_checked(self):
        local = Lock.build(get(), SEED)
        ftx = funding_tx(local.script)

        def tamper(chunk, at):
            dev = device()
            fake = dev.transport
            orig = fake._withdraw

            def withdraw(p1, data):
                out = orig(p1, data)
                if p1 == 3:
                    c = bytearray(fake.chunks[chunk])
                    c[at] ^= 1
                    fake.chunks[chunk] = bytes(c)
                return out
            fake._withdraw = withdraw
            return dev
        # round-0 preimage, round-1 preimage, a menu signature's s, the co-signature, Q.
        for chunk, at in [(0, 3), (1, 40), (2, 100), (3, 60), (4, 20), (4, 80)]:
            with self.subTest(chunk=chunk, at=at):
                with self.assertRaises(NotVerified):
                    self.assemble(lock_from_device(tamper(chunk, at), 7), ftx,
                                  funding_tx=ftx.serialize())


SPECULOS = os.environ.get('PQB_SPECULOS')
SPECULOS_MNEMONIC = ('glory promote mansion idle axis finger extra february uncover one trip '
                     'resource lawn turtle enact monster seven myth punch hobby comfort wild '
                     'raise skin')


@unittest.skipUnless(SPECULOS, 'set PQB_SPECULOS to a Speculos API URL running the QSB app')
class TestRealApp(unittest.TestCase):
    """Read-only checks against the real app: its derivation is pqb's."""

    @staticmethod
    def approve_export():
        """Drive the Nano Speculos choice while a client call waits for APDU approval."""
        base = SPECULOS.rstrip('/')

        def screen():
            with urllib.request.urlopen(base + '/events?currentscreenonly=true', timeout=5) as r:
                return [event['text'] for event in json.load(r)['events']]

        def press(button):
            req = urllib.request.Request(
                base + '/button/' + button,
                data=json.dumps({'action': 'press-and-release'}).encode(),
                headers={'Content-Type': 'application/json'},
            )
            with urllib.request.urlopen(req, timeout=5):
                pass

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if any('Share ALL PQB vault' in line for line in screen()):
                break
            time.sleep(0.1)
        else:
            raise AssertionError('export approval prompt did not appear')
        for _ in range(20):
            if any('Share for 10 min' in line for line in screen()):
                press('both')
                return
            press('right')
            time.sleep(0.1)
        raise AssertionError('export approval button did not appear')

    def test_the_apps_vaults_are_pqb_vaults(self):
        dev = PqbDevice(SpeculosTransport(SPECULOS, timeout=30))
        root = bip85.root_from_text(SPECULOS_MNEMONIC, passphrase='')
        for v in (0, 5):
            entropy, _, _ = bip85.child(root, v)
            seed = bip85.vault_seed(entropy, 'PQB', True, 'main', version='v1')
            if v == 0:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    result = pool.submit(lock_from_device, dev, v)
                    self.approve_export()
                    lock = result.result(timeout=30)
            else:
                lock = lock_from_device(dev, v)
            self.assertEqual(lock.script, Lock.build(get(), seed).script)


class TestPublicExport(unittest.TestCase):
    def test_rejected_renewal_clears_fake_grant(self):
        dev = device()
        dev.authorize_public_export()
        self.assertTrue(dev.transport.public_export_approved)
        dev.transport.approve = False
        with self.assertRaises(DeviceError) as e:
            dev.authorize_public_export()
        self.assertEqual(e.exception.sw, 0x6985)
        self.assertFalse(dev.transport.public_export_approved)

    def test_legacy_recovery_reads_do_not_request_unsupported_export(self):
        dev = device()
        dev.transport.version = (0, 3, 0)
        recovered = lock_from_device(dev, 7)
        self.assertEqual(recovered.script, Lock.build(get(), SEED).script)
        self.assertNotIn((0x15, 0), dev.transport.log)

    def test_direct_legacy_reads_and_withdraw_validate_before_fallback(self):
        local = Lock.build(get(), SEED)
        ftx = funding_tx(local.script)
        funding = {'txid': ftx.txid_hex, 'vout': 1, 'amount': 100_000}
        tx = adapter.unsigned_tx(funding, DEST, pin_nonce=123456789)
        dev = device()
        dev.transport.version = (0, 3, 0)
        self.assertEqual(dev.vault(7)['status'], 'allocated')
        self.assertEqual(dev.transport.log[:4], [(0x15, 0), (0x04, 0),
                                                 (0x03, 0), (0x11, 0)])
        direct = device()
        direct.transport.version = (0, 3, 0)
        direct.withdraw(7, tx, ftx.serialize(), TestDisclosure.SEL[0],
                        TestDisclosure.SEL[1], [11, 0, 15], chain=Chain(ftx),
                        expected_script=local.script)
        self.assertEqual(direct.transport.log[:4], [(0x15, 0), (0x04, 0),
                                                    (0x03, 0), (0x40, 0)])
        self.assertEqual(direct.transport.log.count((0x15, 0)), 1)

    def test_follow_up_read_retries_status_screen_refusals_with_a_bound(self):
        dev = device(status_refusals_after_export=2)
        with patch('pqb_ledger.device.time.sleep') as sleep:
            self.assertEqual(dev.vault(7)['status'], 'allocated')
        self.assertEqual(dev.transport.log[-4:], [(0x15, 0), (0x11, 0),
                                                  (0x11, 0), (0x11, 0)])
        self.assertEqual(sleep.call_count, 2)

        # A renewal after device expiry encounters the same status screen.
        dev.transport.public_export_approved = False
        with patch('pqb_ledger.device.time.sleep') as sleep:
            self.assertEqual(dev.vault(7)['status'], 'allocated')
        self.assertEqual(dev.transport.log[-5:], [(0x11, 0), (0x15, 0), (0x11, 0),
                                                  (0x11, 0), (0x11, 0)])
        self.assertEqual(sleep.call_count, 2)

        stuck = device(status_refusals_after_export=21)
        with patch('pqb_ledger.device.time.sleep') as sleep:
            with self.assertRaises(DeviceError) as e:
                stuck.state()
        self.assertEqual(e.exception.sw, 0x6901)
        self.assertEqual(stuck.transport.log, [(0x15, 0)] + [(0x14, 0)] * 21)
        self.assertEqual(sleep.call_count, 20)

    def test_reads_require_approval_and_client_renews_after_expiry(self):
        dev = device()
        with self.assertRaises(DeviceError) as e:
            dev._send(0x11, 0, (7).to_bytes(4, 'big'))
        self.assertEqual(e.exception.sw, 0x6A98)
        dev.vault(7, display=True)
        self.assertEqual(dev.transport.log[-1], (0x11, 1))
        dev.vault(7)
        self.assertEqual(dev.transport.log[-2:], [(0x15, 0), (0x11, 0)])
        dev.transport.public_export_approved = False  # Simulate the device timer expiring.
        dev.vault(7)
        self.assertEqual(dev.transport.log[-3:], [(0x11, 0), (0x15, 0), (0x11, 0)])
        dev.revoke_public_export()
        self.assertFalse(dev.transport.public_export_approved)
        with self.assertRaises(DeviceError) as e:
            dev._send(0x11, 0, (7).to_bytes(4, 'big'))
        self.assertEqual(e.exception.sw, 0x6A98)
