---
title: Account Key in Account Code
description: Account code names a key and execution code, and only a CONFIGURE frame of the sender can change it
author: Taek (@leekt)
discussions-to: TBD
status: Draft
type: Standards Track
category: Core
created: 2026-12-28
requires: 2780, 2929, 3541, 6780, 7702, 7851, 7928, 8037, 8038, 8141, 8565
---

## Abstract

This EIP separates how an account is authenticated from what it executes. It adds one account code format, `KEY_CODE_PREFIX || execution || verifier || key`, and one frame mode, `CONFIGURE`, for [EIP-8141](./eip-8141.md) transactions. The default code authenticates an account that holds the format against the `verifier` and `key` in its code, without reading storage. Calls to the account, and its `SENDER` and `DEFAULT` frames, run the code of `execution`. Once an account holds the format, only a `CONFIGURE` frame in the account's own transaction can change it. No code that the EVM executes can.

## Motivation

In many account designs, the code that validates a transaction is also the code that executes it. This has two consequences for nodes:

- **Nodes have to simulate wallet code.** A node cannot know what arbitrary code does without running it, and it does this work before it knows that a fee will be paid. EIP-8141 bounds the work with a gas limit and with restrictions on what validation code may access. [EIP-8130](./eip-8130.md) names the same cost as a reason to separate authentication from account logic.
- **One transaction can invalidate many.** If execution code can change the key, the verifier or the code of its account, one transaction can call many accounts and make each of them change its own authentication. Each pending transaction of these accounts can become invalid. Keeping this state in the storage of each account makes the attacker pay for a write per account, but does not prevent the attack. A node learns which accounts are affected only from the result of execution.

Restricting execution code is not a good answer. Wallets need batching, session policies, callbacks and upgrades, and a list of permitted wallet implementations would make each new feature a matter of mempool policy. This EIP restricts authentication instead: it is evaluated by the default code, and it changes only in a frame that is visible in the transaction. Execution code stays arbitrary.

The default code of EIP-8141 already authenticates an account without wallet code, but it keeps a key other than the ECDSA key in two or three storage slots. Each transaction reads those slots, and if the account is given execution code, that code can write them. An account's code is already loaded to decide how a frame that targets the account behaves. If the key is part of that code, the same load yields everything that authentication needs, and the key is out of reach of `SSTORE`.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

Names that this EIP does not define have their meaning from EIP-8141 and the EIPs it references. `||` denotes byte concatenation.

### Constants

| Name | Value |
| --- | --- |
| `KEY_CODE_PREFIX` | TBD, 3 bytes, starting with `0xef` |
| `CONFIGURE` | TBD, a frame mode |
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

If `execution` is not the zero address, a `SENDER` or `DEFAULT` frame whose resolved target holds key code, and any message call to such an account, executes the code of `execution` as [EIP-7702](./eip-7702.md) specifies for an account whose code is `0xef0100 || execution`. This covers access charges, precompiles, and an `execution` whose code is itself a delegation indicator. An `execution` that holds key code is not followed either, and is treated as such a delegation indicator. The same holds for an EIP-7702 or [EIP-7851](./eip-7851.md) delegation to an account that holds key code. For the runtime charges of [EIP-2780](./eip-2780.md), a transaction recipient with such key code is a delegated account.

If `execution` is the zero address, a `SENDER` or `DEFAULT` frame executes the default code, and a message call executes empty code. The zero address is not accessed: no delegation access is charged for it, including under EIP-2780, and it is added neither to `accessed_addresses` ([EIP-2929](./eip-2929.md)) nor to the block access list.

Execution code cannot approve execution for its account. The `APPROVE` instruction halts exceptionally if the current account holds key code and `scope` includes `APPROVE_EXECUTION`. This does not affect the approval that the default code makes in a `VERIFY` frame.

### `CONFIGURE` frames

The set of valid frame modes gains `CONFIGURE`. A `CONFIGURE` frame changes how `tx.sender` is authenticated or which code it executes. It is evaluated by the protocol and runs no EVM code.

The atomic batch flag is valid with `CONFIGURE`. The static constraints of EIP-8141 accept the mode and gain these checks:

```python
if frame.mode == CONFIGURE:
    assert frame.target is None
    assert frame.flags & APPROVE_SCOPE_MASK == 0
    assert len(frame.data) >= 1
```

As for every mode other than `SENDER`, `frame.value` is zero. The resolved target is `tx.sender`.

`sender_approved` must be `true` when a `CONFIGURE` frame starts. If it is not, the transaction is invalid. This check comes before any gas of the frame is charged, so the frame's gas limits do not affect the result. It does not apply to a frame that is skipped as part of a failed atomic batch.

The access to `tx.sender` is then charged at frame entry as for any frame, and the frame is evaluated in place of the dispatch on the code of the resolved target:

1. If `tx.sender` has code, is not a keyed account and does not hold key code, revert.
2. If `frame.data[0] == SET_KEY_CODE_SELECTOR`, perform the [set-key-code operation](#set-key-code-operation).
3. If `frame.data[0] == SET_DELEGATE_SELECTOR`, perform the set-delegate operation of EIP-8141. For a sender that holds key code, it replaces the key code with `0xef0101 || delegate`.
4. Otherwise, revert.

A frame that reverts or halts exceptionally does not make the transaction invalid.

A later EIP MAY add operations. Each MUST require that the transaction proves the current key of `tx.sender`, MUST change only state that belongs to `tx.sender`, and MUST NOT run EVM code. An operation of a `CONFIGURE` frame MUST NOT be reachable from EVM code.

### Set-key-code operation

`frame.data` is `SET_KEY_CODE_SELECTOR || execution || verifier || key`. The operation is evaluated as follows:

1. If `len(frame.data)` is less than 73 or greater than 105, or `execution` is `DEFAULT_ACCOUNT`, revert.
2. If the transaction does not prove the current key of `tx.sender`, revert.
3. If `proves_key(tx, verifier, key)` is false, revert.
4. Let `new_code` be `KEY_CODE_PREFIX || execution || verifier || key`.
5. If `tx.sender` does not exist under the existence rule of [EIP-8037](./eip-8037.md), charge `STATE_BYTES_PER_NEW_ACCOUNT * CPSB` from `state_gas_left`.
6. Charge `ACCOUNT_WRITE + 6 * ceil(len(new_code) / 32)` from `gas_left` and `len(new_code) * CPSB` from `state_gas_left`. `ACCOUNT_WRITE` is the parameter of [EIP-8038](./eip-8038.md).
7. Set the code of `tx.sender` to `new_code`.

The frame then ends successfully, with no return data and no logs. A failed check in steps 1 to 3 reverts. A charge that its pool cannot cover halts the frame exceptionally, including a charge for reading the current key of a keyed account from storage. Those reads are charged and recorded as in the set-key operation of EIP-8141. The operation changes neither the sender's nonce nor the approval context. The write is an ordinary state change of the frame, and [EIP-7928](./eip-7928.md) records it as it records any other code change of `tx.sender`, which excludes a write that leaves the code as it was. Neither `execution` nor `verifier` is accessed, and neither is added to `accessed_addresses` or to the block access list.

The same operation installs key code, replaces the key, and replaces `execution`. When the key does not change, one claim satisfies steps 2 and 3.

### Operations in `SENDER` frames

If `tx.sender` holds key code whose `execution` is not the zero address, a `SENDER` frame that targets it runs the code of `execution`, whatever `frame.data` contains. No operation of the default code is reached.

If `execution` is the zero address, the frame executes the default code. The set-key and set-delegate operations of EIP-8141 then revert, and the vouch operation applies unchanged. Execution code can use the `VOUCH` instruction of [EIP-8565](./eip-8565.md).

For any other sender, the operations in `SENDER` frames are unchanged.

### Contract creation

[EIP-3541](./eip-3541.md) is modified: a contract creation whose returned code is key code does not fail because of its first byte. The code is deposited under the usual rules and charges. All other code that starts with `0xef` is rejected as before.

### Other ways to change code

`SELFDESTRUCT` executed by an account that holds key code behaves as [EIP-6780](./eip-6780.md) specifies for an account that was not created in the same transaction: it transfers the balance and does not delete the account. An account that holds key code at the end of a transaction is not deleted.

If `SETCODEFROM` of [EIP-8298](./eip-8298.md) is active, it MUST halt exceptionally if the current account holds key code, before it charges `SETCODEFROM_SOURCE_GAS`. Key code starts with `0xef`, so it is already not a valid source.

The following already hold under the referenced EIPs and MUST remain so:

- An EIP-7702 authorization whose authority holds key code is invalid and is skipped.
- `SETSELFDELEGATE` of [EIP-7851](./eip-7851.md) halts exceptionally when the current account holds key code.
- A transaction of any type other than a frame transaction is invalid if its sender holds key code.

A later EIP that adds another way to replace account code MUST NOT let execution code replace or remove key code.

Together, these rules give the following property: once an account holds key code, only a `CONFIGURE` frame in a transaction of that account can replace or remove it. No instruction can, in any call context.

### Public mempool

A sender that holds key code uses the default code for the purposes of the public mempool. A deploy frame may install key code. All other rules of EIP-8141 apply unchanged, including the rule on which verifiers a `PROOF` frame may target.

A `CONFIGURE` frame MUST NOT be part of the validation prefix. It may appear in the execution body.

The validity of a pending transaction from such a sender depends on the sender's nonce, balance and code, and on no storage. Its code changes only in a transaction of the same sender, which also increments the sender's nonce.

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

Setup saves 137,422 gas. After that, one key replacement costs as much extra as about 28 transactions save, and one replacement of the execution code as much as about 30.

These figures compare standard gas. They do not apply to a transaction that pays the calldata floor instead. EIP-8141 gives a floor of about 290,000 gas for a simple leanSPHINCS transfer, which is above its standard cost, so the 4,200 gas saved does not lower the fee of that transfer.

The format therefore suits an account that keeps its key and execution code for many transactions. An account that changes its execution code often is better served by the key in storage.

### Full charge on replacement

Every write is charged for the full length of the new code, although the old code is replaced. Clients store code by its hash and in general do not delete code that an account stops using. Key code is unique to an account, so each replacement adds an entry to the code database.

EIP-7851 charges no state gas when one 23-byte indicator replaces another. Applying that approach here, and charging only for growth in length, would reduce the last two rows of the table to 9,018 gas. It would also let an account add up to 107 bytes to the code database per write without paying for them. This EIP uses the full charge until client data shows that it is not needed.

### One key

The code holds one key, because the default code tests one key. Thresholds and multiple schemes belong in a verifier, where `key` can commit to the set of signers. Session keys, spending limits and similar rules belong in the execution code. The protocol then has no key management interface to define.

### A frame mode for changes

A change could instead be a `SENDER` frame, either to the account itself or to a reserved address such as `DEFAULT_ACCOUNT`. A `SENDER` frame is a call from the account, and execution code makes calls from the account too. The two look the same to the target: same caller, same address, same data. Such a design is safe only through a rule that the reserved address acts for a top-level frame and not for a call, and each client has to apply that exception correctly.

This EIP does not give calls that meaning at all. Execution and configuration use different modes, so there is no exception to maintain. This has three effects:

- **It is out of reach of execution code.** A frame mode is a field of the transaction. No instruction can produce one.
- **It is visible.** Nodes, wallets and hardware signers can see from the transaction alone that it may change the sender's authentication, and which contents it would write.
- **It is limited to the sender.** The target is always `tx.sender`. A transaction that includes the frame also uses up the sender's nonce, so a change adds no new way to invalidate a pending transaction with the same nonce.

The mode needs no approval scope or signing hash of its own. A signature covers all frames of the transaction, and the operation tests the claims for the current key and for the new key itself. Because the protocol evaluates the frame whatever code the account holds, the account's operations need neither a reserved selector in the interface of its execution code nor a separate target.

The set-key-code operation always takes the complete contents of the code, so the frame data that the user signs shows the resulting account in full.

The mode number is left open until it is coordinated with other drafts that add frame modes to EIP-8141: [EIP-7906](./eip-7906.md), [EIP-8209](./eip-8209.md), [EIP-8288](./eip-8288.md) and [EIP-8425](./eip-8425.md).

### What `CONFIGURE` does not prevent

Execution code can still make a pending transaction of its account invalid in two ways. It can spend the balance that pays for the transaction, and it can increment the account's nonce with `CREATE` or `CREATE2`. One transaction can do either for many accounts. Preventing this would restrict what accounts can execute, which this EIP avoids. The limit of one pending transaction per sender in EIP-8141 bounds the effect to one transaction per account.

The property also covers only accounts that hold key code. A wallet that authenticates its own transactions, and keeps its keys in its own storage, is not affected by this EIP.

### Keystores

A keystore contract such as [EIP-8571](./eip-8571.md) lets an account hold several keys that outlive a change of wallet. Its entries are written by calls from the account, so execution code can write them. This EIP does not change that. If a keystore becomes a source of authentication for the default code, a later EIP can add a `CONFIGURE` operation for its entries and exclude other writes to them. The rules for added operations keep the property that one transaction changes the authentication of at most one account.

### Relation to application code for keyed accounts

Pull request 13041 of the EIPs repository proposes an indicator that gives a keyed account execution code and keeps its key in storage. Both proposals separate authentication from execution. They differ in where the key is held and in how the account is changed: that proposal uses `SENDER` frames to `DEFAULT_ACCOUNT`, and this one uses `CONFIGURE` frames. In that proposal, `SSTORE` in the execution code can also write the slots that hold the key. Here it cannot. The two can be combined into one proposal, with key code as a variant of the account format.

### Prefix

[EIP-8476](./eip-8476.md) uses the exact code `0xef0200`, and EIP-8141 mentions `0xef02` as an example for public key aliases. The prefix is left open until these uses are coordinated.

### Example: migrating an account

```text
#  mode       target                data
0  PROOF      SECP256K1_VERIFIER    claim(sender, sig_hash) || ecdsa_sig
1  PROOF      LEANSPHINCS_VERIFIER  claim(key, sig_hash) || signature
2  VERIFY     sender                empty
3  CONFIGURE  null                  SET_KEY_CODE_SELECTOR || execution || LEANSPHINCS_VERIFIER || key
```

Frame 2 approves the transaction with the current ECDSA key. Frame 3 tests both claims and writes the key code. To change the account later, the wallet proves the current key and any new key, and includes the same kind of `CONFIGURE` frame.

### Example: a new account

An account can be created with key code through the factory of [EIP-7997](./eip-7997.md). With `L` as the length of the key code in one byte, a minimal initcode is:

```text
0x60 || L || 0x8060093d393df3 || key_code
```

The `CREATE2` address commits to the initcode, and so to `execution`, `verifier` and `key`. With a 40-byte key, creating the account takes 126,990 state gas if the address already exists, for example because it holds a balance, and 310,590 otherwise. Both fit `MAX_VERIFY_STATE_GAS`. The first transaction of the account can therefore use the public mempool.

## Backwards Compatibility

This EIP requires a hard fork. It does not change existing accounts until they install key code.

A frame transaction with a `CONFIGURE` frame was invalid before. EIP-8141 advises code that inspects other frames before it approves to reject modes that it does not recognize. Code that follows this advice rejects `CONFIGURE` frames until it is updated.

Tools that recognize a delegated account by a 23-byte indicator do not recognize key code. The address of the execution code is at the same offset, bytes 3 to 22.

With [EIP-8151](./eip-8151.md), `ecRecover` returns empty output for an account with key code unless the account has vouched for the signature, as for a keyed account.

An account with an EIP-7702 delegation runs its delegate in its own frames. It has to clear the delegation before it can install key code. An account with an ECDSA-disabled delegation to a wallet has to return to the default code first, with `SETSELFDELEGATE`.

## Test Cases

| Case | Expected result |
| --- | --- |
| `VERIFY` frame, claim for the key in the code | Approved, no storage read |
| `VERIFY` frame, claim for another key or another verifier | Reverts, transaction is invalid |
| Set-key-code without a claim for the current key | Reverts |
| Set-key-code without a claim for the new key | Reverts |
| Set-key-code with a key of 31 or 65 bytes | Reverts |
| Set-key-code with `DEFAULT_ACCOUNT` as `execution` | Reverts |
| Set-key-code from a sender whose `execution` is not zero | Code is replaced, `execution` does not run |
| `CONFIGURE` frame with a target, a value, an approval scope or empty data | Transaction is invalid |
| `CONFIGURE` frame before the sender has approved execution, with any gas limit | Transaction is invalid |
| `CONFIGURE` frame with an unknown selector | Reverts |
| `CONFIGURE` frame from a sender with an EIP-7702 delegation or other contract code | Reverts |
| `CONFIGURE` set-delegate from a sender with key code | Code is `0xef0101 \|\| delegate` |
| `SENDER` frame with set-key or set-delegate data to a sender with key code and zero `execution` | Reverts |
| `CONFIGURE` frame in an atomic batch whose later frame fails | Code is unchanged |
| Transaction that calls many accounts with key code | No key code changes |
| `SETSELFDELEGATE`, or `SETCODEFROM` if active, in the execution code | Exceptional halt, code is unchanged |
| Execution code calls `tx.sender` or `DEFAULT_ACCOUNT` with set-key-code data | An ordinary call, code is unchanged |
| `SELFDESTRUCT` in the execution code, in the transaction that created the account | Balance is transferred, code is unchanged |
| `DEFAULT` frame in which the execution code uses `APPROVE` with `APPROVE_EXECUTION` | Exceptional halt, no approval |
| `SENDER` frame with set-key data to a sender with key code and non-zero `execution` | `execution` runs with that data, code is unchanged |
| Plain ETH transfer to an account with key code and zero `execution` | No delegation access is charged |
| EIP-7702 authorization by the former ECDSA key | Skipped |
| Creation that returns key code of 75 or 107 bytes | Code is deposited |
| Creation that returns prefixed code of 74 or 108 bytes | Creation fails |

## Security Considerations

### Execution code

Execution code runs in the account's context. It can move every asset of the account, and it can spend the balance that pays for the account's transactions. Users should treat its installation with the care they give an EIP-7702 delegation.

It cannot change the key or the account's code: `SSTORE` does not reach them, `SETSELFDELEGATE` and `SETCODEFROM` halt, and `SELFDESTRUCT` does not delete the account. It cannot approve execution for the account either. A `CONFIGURE` frame does not run execution code, so faulty execution code cannot block its own replacement from inside that transaction. It can still delay the replacement beforehand, by spending the balance or by incrementing the nonce, as described in [What `CONFIGURE` does not prevent](#what-configure-does-not-prevent). A sponsor can pay if the balance is gone, but such a transaction is not eligible for the public mempool.

### Initialization

The set-key-code operation does not call `execution`. If execution code needs an initializing call that anyone could make first, the wallet should place the `CONFIGURE` frame and the `SENDER` frame with that call in one atomic batch.

### Recovery

The same property means that execution code cannot recover an account whose key is lost. An account that needs recovery should use a verifier that supports it, or a wallet that authenticates the account itself.

### Creation does not prove the key

The set-key-code operation requires a proof under the new key. Contract creation does not. A wrong key or an unsuitable verifier in the initcode makes the new account unusable. Wallets should verify a signature with the key before they publish the address.

### Verifier

The account is only as secure as the verifier it names. A verifier that accepts every proof gives the account to anyone. Wallets should use a protocol verifier or a contract verifier that they have checked.

### Stale key in storage

Installing key code on a keyed account does not clear the slots at `KEY_SLOT`. Those slots have no effect while the account holds key code. If the account later moves to a wallet, and the wallet moves it back to the default code with `SETSELFDELEGATE`, the old key becomes active again. A wallet must store the intended key before it does so, as EIP-8141 already requires.

### Signing changes to the account

The account's signature covers every frame, including a `CONFIGURE` frame that another party added with a proof of its own key. Wallets should build such frames only in their own flows and should show them clearly to the user.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
