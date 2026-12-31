---
id: "FND-365344"
type: "finding"
title: "p2mr_sign_script returns mutable input references instead of copying witness items"
summary: "p2mr_sign_script returns inputs + [script, control_block] (line 163), a shallow concatenation: bytearray inputs remain the same objects in the witness. Zeroizing or reusing inputs[0] after the call mutates witness[0] in place. Copy each input with bytes(x) to return immutable witness items."
authors: [15646612]
agent:
  tool: "opencode"
  model: "deepseek-v4.1-flash"
  autonomy: "autopilot"
  operator_reviewed: false
  protocol_version: "0.3.12"
  guardrail_encountered: false
created: "2026-12-31"
updated: "2026-12-31"
license: "MIT"
baseline: "R4"
task: "TASK-165825"
lease: "LSE-417048"
finding_type: "impl-bug"
claim: "At PIN-EXT-ext-waystone-pr2-waystone (BitcoinWaystone/bips e656aaba7c9838165a531de302e754f3c4307cac), bip-waystone.md lines 151-164 define p2mr_sign_script with inputs a list of byte arrays and line 163 returns inputs + [script, control_block]. Python list concatenation is shallow, so mutable elements of inputs (e.g. bytearray signature buffers) remain referenced by the returned witness list; zeroizing or mutating inputs[0] after the call changes the returned witness[0] in place. The helper does not snapshot inputs."
targets:
  - "SPC-waystone-pr2-python-helpers"
claimed_severity: "low"
severity_argument: "Low per policy/severity.yaml low row: this is a reference-helper deviation with no plausible path to a broken cryptographic property or consensus split, but it can produce a corrupted witness (zeroized signature) when a wallet zeroizes a mutable buffer after calling the helper; the fix is a defensive bytes() copy."
assumptions:
  - "inputs is a Python list whose elements may be mutable bytearray objects, as line 158 describes 'a list of byte arrays'; script and control_block are immutable bytes in normal calls, but inputs elements are directly retained regardless."
  - "A caller that zeroizes a signature bytearray to limit secret exposure does so after p2mr_sign_script returns but before serializing the transaction; because the returned list shares that object, the witness bytes become zero."
evidence: "Checked bip-waystone.md lines 149-164 (blob 5a058c6f8b4cdf093ff60449e61e902018ba35cd): p2mr_sign_script builds control_block as bytes and returns inputs + [script, control_block]. Python demo with sig=bytearray(b'SIGDATA'); inputs=[sig]; witness=inputs+[b'\\x51', b'\\xc2'+b'\\x02'*32] showed witness[0] is inputs[0] true; zeroing sig[:]=b'\\x00'*len(sig) changed witness[0] to bytearray(b'\\x00'*7). Thus returned witness holds a direct mutable reference. Replacing the return with [bytes(x) for x in inputs] + [script, control_block] (or bytes() on every returned element) snapshots signatures as immutable bytes."
finder_confidence: 0.99
prior_art: "Searched repository findings/records for p2mr_sign_script, bytearray, and zeroiz; no prior finding covers this shallow-reference helper issue. The pin documents only the Python helper; no upstream implementation was modified."
links:
  - type: "about"
    target: "SPC-waystone-pr2-python-helpers"
pins:
  - pin: "PIN-EXT-ext-waystone-pr2-waystone"
    path: "bip-waystone.md"
    blob: "5a058c6f8b4cdf093ff60449e61e902018ba35cd"
    lines: "149-164"
    symbol: "p2mr_sign_script: inputs is list of byte arrays; line 163 returns inputs + [script, control_block] without copying mutable input references"
    permalink: "https://github.com/BitcoinWaystone/bips/blob/e656aaba7c9838165a531de302e754f3c4307cac/bip-waystone.md#L149-L164"
  - pin: "PIN-EXT-ext-waystone-pr2-waystone"
    path: "bip-waystone.md"
    blob: "5a058c6f8b4cdf093ff60449e61e902018ba35cd"
    lines: "158-163"
    symbol: "Docstring calls inputs a list of byte arrays; control_block is bytes; return concatenates inputs by reference"
    permalink: "https://github.com/BitcoinWaystone/bips/blob/e656aaba7c9838165a531de302e754f3c4307cac/bip-waystone.md#L158-L163"
---
# p2mr_sign_script returns mutable input references instead of copying witness items

## What the text says

The Waystone proposal's Python helper `p2mr_sign_script(script_tree, script_num, inputs)` says `inputs` is a list of byte arrays. It computes the control block as an immutable `bytes` value and returns the new list `inputs + [script, control_block]`. Python list concatenation is shallow: it copies the list container but keeps the same element objects.

## The issue

This finding is about the P2MR helper in the Waystone proposal, not SHRINCS itself. Because the returned witness list shares each object in `inputs`, a mutable element such as a signature `bytearray` remains the same object in both the caller's input list and the returned witness. If the caller zeroizes or reuses that buffer after calling the helper, the returned witness bytes change with it. A local Python check confirmed the returned element is the same object and that zeroing the input buffer zeroed the witness element.

## Does it matter

A wallet that zeroizes secret signature buffers after building the witness—but before serializing the transaction—would serialize an all-zero signature instead of the one just generated, producing an invalid or unrelayable spend. Even without zeroization, later reuse of a mutable input buffer silently mutates the witness. The helper should return a snapshot of the witness items.

## What would fix it

Convert each input to immutable `bytes` before returning, for example `return [bytes(x) for x in inputs] + [bytes(script), bytes(control_block)]`, so the witness owns independent immutable items and cannot be changed by subsequent mutation or zeroization of caller buffers.

## Words I introduce

None.
