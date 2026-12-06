from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from aios.core.errors import LockedError
from aios.wallet import eth, sol
from aios.wallet.keccak import keccak256, keccak256_hex
from aios.wallet.rlp import rlp_decode, rlp_decode_uint, rlp_encode
from aios.wallet.vault import EncryptedVault

# Standard Hardhat Account #0 private key & expected EIP-55 address
HARDHAT_0_PRIV_HEX = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
HARDHAT_0_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
HARDHAT_1_ADDR = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"


class TestWalletCrypto(unittest.TestCase):
    def test_keccak256_empty_and_known_vectors(self) -> None:
        empty_hash = keccak256(b"")
        self.assertEqual(len(empty_hash), 32)
        self.assertEqual(
            empty_hash.hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            keccak256_hex(b"", prefix=True),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        # Multi-rate boundary (>136 bytes) check
        long_msg = b"a" * 200
        self.assertEqual(len(keccak256(long_msg)), 32)
        self.assertNotEqual(keccak256(long_msg), keccak256(b"a" * 199))

    def test_rlp_encode_decode_canonical_roundtrips(self) -> None:
        vectors: list[tuple[object, bytes]] = [
            (b"", b"\x80"),
            (0, b"\x80"),
            (b"\x00", b"\x00"),
            (b"\x7f", b"\x7f"),
            (b"\x80", b"\x81\x80"),
            ("dog", b"\x83dog"),
            (["cat", "dog"], b"\xc8\x83cat\x83dog"),
            ([], b"\xc0"),
            (1024, b"\x82\x04\x00"),
        ]
        for value, expected_encoded in vectors:
            encoded = rlp_encode(value)
            self.assertEqual(encoded, expected_encoded)
            decoded = rlp_decode(encoded)
            if isinstance(value, str):
                self.assertEqual(decoded, value.encode("utf-8"))
            elif isinstance(value, int):
                self.assertEqual(rlp_decode_uint(decoded), value)
            elif isinstance(value, list):
                expected_decoded = [
                    v.encode("utf-8") if isinstance(v, str) else v for v in value
                ]
                self.assertEqual(decoded, expected_decoded)
            else:
                self.assertEqual(decoded, value)

        # Long string (>55 bytes) and nested list canonical roundtrip
        long_bytes = b"x" * 120
        nested = [
            b"header",
            [1, 255, long_bytes, []],
            b"\x01\x02\x03",
        ]
        encoded_nested = rlp_encode(nested)
        decoded_nested = rlp_decode(encoded_nested)
        self.assertEqual(
            decoded_nested,
            [
                b"header",
                [b"\x01", b"\xff", long_bytes, []],
                b"\x01\x02\x03",
            ],
        )

        # Non-canonical RLP encodings must be rejected
        with self.assertRaises(ValueError):
            rlp_decode(b"\x81\x05")  # Single byte < 0x80 encoded with length prefix
        with self.assertRaises(ValueError):
            rlp_decode(b"\xb8\x03abc")  # Long string prefix used for < 56 bytes
        with self.assertRaises(ValueError):
            rlp_decode(b"\xb8\x00")  # Leading zero in length-of-length
        with self.assertRaises(ValueError):
            rlp_decode_uint(b"\x00\x01")  # Leading zero in integer

    def test_hardhat_account_0_eip55_address(self) -> None:
        priv = bytes.fromhex(HARDHAT_0_PRIV_HEX)
        derived_addr = eth.private_key_to_address(priv)
        self.assertEqual(derived_addr, HARDHAT_0_ADDR)
        self.assertEqual(eth.to_checksum_address(HARDHAT_0_ADDR.lower()), HARDHAT_0_ADDR)
        self.assertEqual(eth.to_checksum_address(HARDHAT_0_ADDR.upper()), HARDHAT_0_ADDR)

        pub = eth.private_key_to_public_key(priv)
        self.assertEqual(len(pub), 64)

    def test_eip191_personal_sign_and_verify_roundtrip(self) -> None:
        priv = bytes.fromhex(HARDHAT_0_PRIV_HEX)
        message = "AIOS EIP-191 verification message #1"
        signed = eth.personal_sign(priv, message)

        self.assertEqual(signed["scheme"], "eip191")
        self.assertEqual(signed["signer"], HARDHAT_0_ADDR)
        self.assertTrue(signed["signature"].startswith("0x"))
        self.assertEqual(len(bytes.fromhex(signed["signature"][2:])), 65)

        recovered = eth.verify_personal_sign(message, signed["signature"])
        self.assertEqual(recovered, HARDHAT_0_ADDR)

        # Tampered message must recover a different address
        wrong_recovered = eth.verify_personal_sign("Tampered message", signed["signature"])
        self.assertNotEqual(wrong_recovered, HARDHAT_0_ADDR)

    def test_eip712_sign_typed_data_and_ecrecover_roundtrip(self) -> None:
        priv = bytes.fromhex(HARDHAT_0_PRIV_HEX)
        typed_data = {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"},
                ],
                "Person": [
                    {"name": "name", "type": "string"},
                    {"name": "wallet", "type": "address"},
                ],
                "Mail": [
                    {"name": "from", "type": "Person"},
                    {"name": "to", "type": "Person"},
                    {"name": "contents", "type": "string"},
                    {"name": "nonce", "type": "uint256"},
                ],
            },
            "primaryType": "Mail",
            "domain": {
                "name": "AIOS Mail",
                "version": "1",
                "chainId": 1337,
                "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC",
            },
            "message": {
                "from": {"name": "Alice", "wallet": HARDHAT_0_ADDR},
                "to": {"name": "Bob", "wallet": HARDHAT_1_ADDR},
                "contents": "Hello EIP-712!",
                "nonce": 7,
            },
        }

        signed = eth.sign_typed_data(priv, typed_data)
        self.assertEqual(signed["scheme"], "eip712")
        self.assertEqual(signed["signer"], HARDHAT_0_ADDR)

        digest = eth.hash_typed_data(typed_data)
        self.assertEqual("0x" + digest.hex(), signed["message_hash"])

        r = int(signed["r"], 16)
        s = int(signed["s"], 16)
        v = int(signed["v"])
        recovered = eth.ecrecover(digest, r, s, v)
        self.assertEqual(recovered, HARDHAT_0_ADDR)

        # Mutating typed data produces a different digest and fails signer match
        mutated = dict(typed_data)
        mutated["message"] = dict(typed_data["message"], nonce=8)
        mutated_digest = eth.hash_typed_data(mutated)
        self.assertNotEqual(mutated_digest, digest)
        self.assertNotEqual(eth.ecrecover(mutated_digest, r, s, v), HARDHAT_0_ADDR)

    def test_eip155_legacy_and_eip1559_tx_roundtrip(self) -> None:
        priv = bytes.fromhex(HARDHAT_0_PRIV_HEX)

        # 1. Legacy EIP-155 transaction
        legacy_tx = {
            "chainId": 1337,
            "nonce": 3,
            "gasPrice": 2_000_000_000,
            "gasLimit": 21000,
            "to": HARDHAT_1_ADDR,
            "value": 10**18,
            "data": "0x1234",
        }
        signed_legacy = eth.sign_legacy_tx(priv, legacy_tx)
        self.assertEqual(signed_legacy["tx_type"], "legacy")
        self.assertEqual(signed_legacy["from"], HARDHAT_0_ADDR)
        raw_legacy = bytes.fromhex(signed_legacy["raw_tx"][2:])
        decoded_legacy = rlp_decode(raw_legacy)
        self.assertEqual(len(decoded_legacy), 9)
        v_val = rlp_decode_uint(decoded_legacy[6])
        r_val = rlp_decode_uint(decoded_legacy[7])
        s_val = rlp_decode_uint(decoded_legacy[8])
        recid = v_val - (1337 * 2 + 35)
        self.assertIn(recid, (0, 1))
        signing_payload = rlp_encode(decoded_legacy[:6] + [1337, 0, 0])
        recovered_legacy_sender = eth.ecrecover(
            keccak256(signing_payload), r_val, s_val, recid
        )
        self.assertEqual(recovered_legacy_sender, HARDHAT_0_ADDR)

        # 2. Type-2 EIP-1559 transaction + recover_eip1559_tx roundtrip
        tx_1559 = {
            "chainId": 1337,
            "nonce": 5,
            "maxPriorityFeePerGas": 1_000_000_000,
            "maxFeePerGas": 3_000_000_000,
            "gasLimit": 21000,
            "to": HARDHAT_1_ADDR,
            "value": 250_000_000_000_000_000,
            "data": "0xdeadbeef",
        }
        signed_1559 = eth.sign_eip1559_tx(priv, tx_1559)
        self.assertEqual(signed_1559["tx_type"], "eip1559")
        self.assertTrue(signed_1559["raw_tx"].startswith("0x02"))
        self.assertEqual(signed_1559["from"], HARDHAT_0_ADDR)

        recovered = eth.recover_eip1559_tx(signed_1559["raw_tx"])
        self.assertEqual(recovered["from"], HARDHAT_0_ADDR)
        self.assertEqual(recovered["to"], HARDHAT_1_ADDR)
        self.assertEqual(recovered["chain_id"], 1337)
        self.assertEqual(recovered["nonce"], 5)
        self.assertEqual(recovered["max_priority_fee_per_gas"], 1_000_000_000)
        self.assertEqual(recovered["max_fee_per_gas"], 3_000_000_000)
        self.assertEqual(recovered["gas_limit"], 21000)
        self.assertEqual(recovered["value"], 250_000_000_000_000_000)
        self.assertEqual(recovered["data"], "0xdeadbeef")
        self.assertEqual(recovered["tx_hash"], signed_1559["tx_hash"])

    def test_solana_ed25519_and_base58_roundtrip(self) -> None:
        # Base58 leading-zero preservation
        raw_with_zeros = b"\x00\x00hello-solana\x00\xff"
        b58 = sol.b58encode(raw_with_zeros)
        self.assertTrue(b58.startswith("11"))
        self.assertEqual(sol.b58decode(b58), raw_with_zeros)

        seed, pub, address = sol.generate_keypair()
        self.assertEqual(len(seed), 32)
        self.assertEqual(len(pub), 32)
        self.assertEqual(sol.seed_to_public_key(seed), pub)
        self.assertEqual(sol.seed_to_address(seed), address)

        msg = "Solana Ed25519 message payload"
        signed = sol.sign_message(seed, msg)
        self.assertEqual(signed["scheme"], "ed25519")
        self.assertEqual(signed["signer"], address)

        self.assertTrue(sol.verify_message(address, msg, signed["signature_base58"]))
        self.assertTrue(sol.verify_message(address, msg, signed["signature_hex"]))
        self.assertFalse(sol.verify_message(address, "wrong msg", signed["signature_base58"]))

        _, _, other_address = sol.generate_keypair()
        self.assertFalse(sol.verify_message(other_address, msg, signed["signature_base58"]))

    def test_encrypted_vault_lifecycle_permissions_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "vault.json"
            vault = EncryptedVault(vault_path)

            # Uninitialized vault raises LockedError on access or unlock
            with self.assertRaises(LockedError):
                vault.list_accounts()
            with self.assertRaises(LockedError):
                vault.unlock("correct-passphrase")

            vault.init("correct-passphrase")
            self.assertTrue(vault.exists())
            self.assertTrue(vault.is_unlocked())

            mode = stat.S_IMODE(os.stat(vault_path).st_mode)
            self.assertEqual(mode, 0o600)

            acct = vault.create_account("eth-0", "eth", owner_agent="trader")
            self.assertEqual(acct.name, "eth-0")
            self.assertEqual(acct.owner_agent, "trader")

            vault.lock()
            self.assertFalse(vault.is_unlocked())
            with self.assertRaises(LockedError):
                vault.list_accounts()

            # Wrong passphrase raises LockedError
            with self.assertRaises(LockedError):
                vault.unlock("wrong-passphrase")
            self.assertFalse(vault.is_unlocked())

            # Correct passphrase restores accounts and key material
            vault.unlock("correct-passphrase")
            self.assertTrue(vault.is_unlocked())
            accounts = vault.list_accounts()
            self.assertEqual(len(accounts), 1)
            self.assertEqual(accounts[0].address, acct.address)

            info, priv = vault.get_private_key("eth-0")
            self.assertEqual(info.address, acct.address)
            self.assertEqual(eth.private_key_to_address(priv), acct.address)


if __name__ == "__main__":
    unittest.main()
