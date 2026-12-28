---
title: Account Key in Account Code
description: An account's code names its key and its execution code, so the default code authenticates it without reading storage
author: Taek (@leekt)
discussions-to: TBD
status: Draft
type: Standards Track
category: Core
created: 2026-12-28
requires: 3541, 7702, 7851, 8037, 8038, 8141, 8298
---

## Abstract

This EIP adds one account code format, `KEY_CODE_PREFIX || execution || verifier || key`. The default code of [EIP-8141](./eip-8141.md) authenticates an account that holds it against the `verifier` and `key` in the code. Calls to the account, and its `SENDER` and `DEFAULT` frames, run the code of `execution`. One new operation of the default code installs or replaces the format, and contract creation can deposit it. Authentication reads no storage, and execution code cannot change the key.

## Motivation

EIP-8141 lets an account move to a post-quantum key and stay on the default code. The key is stored in two or three storage slots of the account, and the account runs no code when it is called.

This leaves three costs:

- **Each transaction reads the key from storage.** The default code pays two or three cold storage reads to authenticate the sender. A node that validates the transaction needs those slots in addition to the account and its code.
- **Key setup creates several state entries.** A migrating account writes a delegation indicator and two or three new slots.
- **Execution code shares storage with the key.** If a keyed account is given execution code, that code can write the slots that hold the key, and so take over authentication.

An account's code is already loaded to decide how a frame that targets the account behaves. If the key is part of that code, the same load yields everything that authentication needs. The key is also out of reach of `SSTORE`.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

Names that this EIP does not define have their meaning from EIP-8141 and the EIPs it references. `||` denotes byte concatenation.

### Constants

| Name | Value |
| --- | --- |
| `KEY_CODE_PREFIX` | TBD, 3 bytes, starting with `0xef` |
| `SET_KEY_CODE_SELECTOR` | `0x04` |

### Key code

**Key code** is account code of the following form:

```text
KEY_CODE_PREFIX (3 bytes) || execution (20 bytes) || verifier (20 bytes) || key (32 to 64 bytes)
```

Its length is 75 to 107 bytes, and the length of `key` is the length of the code minus 43. `execution` MUST NOT be `DEFAULT_ACCOUNT`. The zero address as `execution` means that the account has no execution code. Code that starts with `KEY_CODE_PREFIX` and does not meet these rules is not key code and MUST NOT be written to an account.

`EXTCODESIZE`, `EXTCODECOPY` and `EXTCODEHASH` read the key code itself.

### Authentication

The `account_key` function of EIP-8141 gains one case, evaluated first:

```python
def is_key_code(code):
    return (
        code[:3] == KEY_CODE_PREFIX
        and 75 <= len(code) <= 107
        and code[3:23] != DEFAULT_ACCOUNT
    )

def account_key(account):
    code = state[account].code
    if is_key_code(code):
        return code[23:43], code[43:]
    ...  # as in EIP-8141
```

A `VERIFY` frame whose resolved target holds key code executes the default code. It does not access `execution` and reads no storage. A `PROOF` frame whose resolved target holds key code halts exceptionally, as for a delegated account.

### Execution

If `execution` is not the zero address, a `SENDER` or `DEFAULT` frame whose resolved target holds key code, and any message call to such an account, executes the code of `execution` as [EIP-7702](./eip-7702.md) specifies for an account whose code is `0xef0100 || execution`. This covers access charges, precompiles, and an `execution` whose code is itself a delegation indicator. An `execution` that holds key code is not followed either, and is treated as such a delegation indicator.

If `execution` is the zero address, a `SENDER` or `DEFAULT` frame executes the default code, and a message call executes empty code.

### Set-key-code operation

The default code gains a rule, evaluated before its rule for other `SENDER` frames:

- If `mode` is `SENDER`, `resolved_target == tx.sender`, `len(frame.data) >= 1` and `frame.data[0] == SET_KEY_CODE_SELECTOR`, perform the set-key-code operation.

`frame.data` is `SET_KEY_CODE_SELECTOR || execution || verifier || key`. The operation is evaluated as follows:

1. If `len(frame.data)` is less than 73 or greater than 105, or `execution` is `DEFAULT_ACCOUNT`, revert.
2. If the transaction does not prove the current key of `tx.sender`, revert.
3. If `proves_key(tx, verifier, key)` is false, revert.
4. Let `new_code` be `KEY_CODE_PREFIX || execution || verifier || key`.
5. If `tx.sender` does not exist under the existence rule of [EIP-8037](./eip-8037.md), charge `STATE_BYTES_PER_NEW_ACCOUNT * CPSB` from `state_gas_left`.
6. Charge `ACCOUNT_WRITE + 6 * ceil(len(new_code) / 32)` from `gas_left` and `len(new_code) * CPSB` from `state_gas_left`. `ACCOUNT_WRITE` is the parameter of [EIP-8038](./eip-8038.md).
7. Set the code of `tx.sender` to `new_code`.

The frame then ends successfully, with no return data and no logs. A failed check in steps 1 to 3 reverts. A charge that its pool cannot cover halts the frame exceptionally. Neither `execution` nor `verifier` is accessed. `frame.value` is handled at frame entry, and the operation changes neither the sender's nonce nor the approval context. The write is an ordinary state change of the frame.

The same operation installs key code, replaces the key, and replaces `execution`. When the key does not change, one claim satisfies steps 2 and 3.

### Other operations of the default code

For a `tx.sender` that holds key code:

- The set-key operation of EIP-8141 reverts.
- The set-delegate operation applies unchanged. It replaces the key code with `0xef0101 || delegate`.
- The vouch operation applies unchanged.

### Frames to the default account

A `SENDER` frame whose resolved target is `DEFAULT_ACCOUNT` acts for `tx.sender`. If `frame.value` is zero and `tx.sender` has no code, is a keyed account, or holds key code, the frame executes the default code with `tx.sender` in place of its resolved target. Otherwise, the frame reverts.

### Contract creation

[EIP-3541](./eip-3541.md) is modified: a contract creation whose returned code is key code does not fail because of its first byte. The code is deposited under the usual rules and charges. All other code that starts with `0xef` is rejected as before.

### Other ways to change code

`SETCODEFROM` of [EIP-8298](./eip-8298.md) MUST halt exceptionally if the current account holds key code. Key code starts with `0xef`, so it is already not a valid source.

The following already hold under the referenced EIPs and MUST remain so:

- An EIP-7702 authorization whose authority holds key code is invalid and is skipped.
- `SETSELFDELEGATE` of [EIP-7851](./eip-7851.md) halts exceptionally when the current account holds key code.
- A transaction of any type other than a frame transaction is invalid if its sender holds key code.

A later EIP that adds another way to replace account code MUST state whether it applies to key code. If it does not, it does not apply.

### Public mempool

A sender that holds key code uses the default code for the purposes of the public mempool. A deploy frame may install key code. All other rules of EIP-8141 apply unchanged, including the rule on which verifiers a `PROOF` frame may target.

The validity of a pending transaction from such a sender depends on the sender's nonce, balance and code, and on no storage.

## Rationale

### Key in code

Putting the key in the code moves its cost from every transaction to the transactions that change it. The table compares it with a keyed account of EIP-8141 that stores its key at `KEY_SLOT` and selects execution code with a 23-byte indicator that can be replaced without state gas. It uses a 40-byte leanSPHINCS key and the parameters of EIP-8037 and EIP-8038. Both columns leave out what is the same in both designs: proofs, frame costs, calldata, and access to the sender and to `execution`.

| Action | Key in storage | Key in code |
| --- | ---: | ---: |
| Authenticate the sender, per transaction | 4,200 | 0 |
| Move a funded account without code to a new key and set execution code | 273,430 | 136,008 |
| Replace the key | 20,400 | 136,008 |
| Replace the execution code | 9,200 | 136,008 |

The values are the sum of execution gas and state gas, calculated from the specifications and not measured on a client. The last three rows do not include the authentication of the transaction itself, so storage reads in them are warm.

Setup saves 137,422 gas. After that, one key replacement costs as much extra as about 28 transactions save, and one replacement of the execution code as much as about 30. The format therefore suits an account that keeps its key and execution code for many transactions. An account that changes its execution code often is better served by the key in storage.

### Full charge on replacement

Every write is charged for the full length of the new code, although the old code is replaced. Clients store code by its hash and in general do not delete code that an account stops using. Key code is unique to an account, so each replacement adds an entry to the code database.

EIP-7851 charges no state gas when one 23-byte indicator replaces another. Applying that approach here, and charging only for growth in length, would reduce the last two rows of the table to 9,018 gas. It would also let an account add up to 107 bytes to the code database per write without paying for them. This EIP uses the full charge until client data shows that it is not needed.

### One key

The code holds one key, because the default code tests one key. Thresholds and multiple schemes belong in a verifier, where `key` can commit to the set of signers. Session keys, spending limits and similar rules belong in the execution code. The protocol then has no key management interface to define.

### One operation

An earlier version of this design had a separate frame mode, approval scope and signing hash for changes to the account. The proof frames of EIP-8141 make them unnecessary. A signature covers all frames of the transaction, and the operation tests the claims for the current key and for the new key itself.

The operation always takes the complete contents of the code, so the frame data that the user signs shows the resulting account in full.

### Reaching the default code

The account's own frames run `execution`, so its operations need another target. `DEFAULT_ACCOUNT` already stands for the default code and holds no code. Reserving a selector in the account's own frames would conflict with the interfaces of existing contracts. A frame with value reverts, because the value would otherwise go to an address that nobody controls.

### Relation to application code for keyed accounts

Pull request 13041 of the EIPs repository proposes an indicator that gives a keyed account execution code and keeps its key in storage. Both proposals separate authentication from execution in the same way, and use the same route to the default code. They differ in where the key is held. The two can be combined into one proposal, with key code as a variant of the account format.

### Prefix

[EIP-8476](./eip-8476.md) uses the exact code `0xef0200`, and EIP-8141 mentions `0xef02` as an example for public key aliases. The prefix is left open until these uses are coordinated.

### Example: migrating an account

```text
#  mode    target                data
0  PROOF   SECP256K1_VERIFIER    claim(sender, sig_hash) || ecdsa_sig
1  PROOF   LEANSPHINCS_VERIFIER  claim(key, sig_hash) || signature
2  VERIFY  sender                empty
3  SENDER  sender                SET_KEY_CODE_SELECTOR || execution || LEANSPHINCS_VERIFIER || key
```

Frame 2 approves the transaction with the current ECDSA key. Frame 3 tests both claims and writes the key code. To change the account later, the wallet proves the current key and any new key, and sends the same data to `DEFAULT_ACCOUNT`.

### Example: a new account

An account can be created with key code through the factory of [EIP-7997](./eip-7997.md). With `L` as the length of the key code in one byte, a minimal initcode is:

```text
0x60 || L || 0x8060093d393df3 || key_code
```

The `CREATE2` address commits to the initcode, and so to `execution`, `verifier` and `key`. With a 40-byte key, creating the account takes 310,590 state gas, which fits `MAX_VERIFY_STATE_GAS`. The first transaction of the account can therefore use the public mempool.

## Backwards Compatibility

This EIP requires a hard fork. It does not change existing accounts until they install key code.

A `SENDER` frame to `DEFAULT_ACCOUNT`, and a `SENDER` frame to an account on the default code whose data starts with `SET_KEY_CODE_SELECTOR`, returned successfully without effect before. They now act for the sender or revert.

Tools that recognize a delegated account by a 23-byte indicator do not recognize key code. The address of the execution code is at the same offset, bytes 3 to 22.

With [EIP-8151](./eip-8151.md), `ecRecover` returns empty output for an account with key code unless the account has vouched for the signature, as for a keyed account.

An account with an EIP-7702 delegation runs its delegate in its own frames. It has to clear the delegation before it can install key code.

## Test Cases

| Case | Expected result |
| --- | --- |
| `VERIFY` frame, claim for the key in the code | Approved, no storage read |
| `VERIFY` frame, claim for another key or another verifier | Reverts, transaction is invalid |
| Set-key-code without a claim for the current key | Reverts |
| Set-key-code without a claim for the new key | Reverts |
| Set-key-code with a key of 31 or 65 bytes | Reverts |
| Set-key-code with `DEFAULT_ACCOUNT` as `execution` | Reverts |
| Set-key-code to `DEFAULT_ACCOUNT` from a sender whose `execution` is not zero | Code is replaced |
| `SENDER` frame with nonzero value to `DEFAULT_ACCOUNT` | Reverts |
| `SETSELFDELEGATE` or `SETCODEFROM` in the execution code | Exceptional halt, code is unchanged |
| EIP-7702 authorization by the former ECDSA key | Skipped |
| Creation that returns key code of 75 or 107 bytes | Code is deposited |
| Creation that returns prefixed code of 74 or 108 bytes | Creation fails |

## Security Considerations

### Execution code

Execution code runs in the account's context. It can move every asset of the account, and it can spend the balance that pays for the account's transactions. Users should treat its installation with the care they give an EIP-7702 delegation.

It cannot change the key or the account's code: `SSTORE` does not reach them, and `SETSELFDELEGATE` and `SETCODEFROM` halt. The holder of the key can therefore always replace faulty execution code, as long as the account can pay for the transaction or a sponsor pays for it.

### Recovery

The same property means that execution code cannot recover an account whose key is lost. An account that needs recovery should use a verifier that supports it, or a wallet that authenticates the account itself.

### Creation does not prove the key

The set-key-code operation requires a proof under the new key. Contract creation does not. A wrong key or an unsuitable verifier in the initcode makes the new account unusable. Wallets should verify a signature with the key before they publish the address.

### Verifier

The account is only as secure as the verifier it names. A verifier that accepts every proof gives the account to anyone. Wallets should use a protocol verifier or a contract verifier that they have checked.

### Stale key in storage

Installing key code on a keyed account does not clear the slots at `KEY_SLOT`. Those slots have no effect while the account holds key code. If the account later moves to a wallet, and the wallet moves it back to the default code with `SETSELFDELEGATE`, the old key becomes active again. A wallet must store the intended key before it does so, as EIP-8141 already requires.

### Signing changes to the account

The account's signature covers every frame, including a set-key-code frame that another party added with a proof of its own key. Wallets should build such frames only in their own flows and should show them clearly to the user.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
