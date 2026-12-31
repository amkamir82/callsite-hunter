---
name: review-finding
description: Decide by reading the source whether a finding is a real defect. Use when triaging or labelling findings.
---
Read, in this order: the original fix, the flagged function in full, the callee, then the callers.

Answer with evidence (file and line, in private notes only):

1. **Can the value go bad?** Can the callee really fail or return that value, or can the argument
   really take it? From what source: file content, API caller, or only lack of memory?
2. **What stops it?** An earlier or later check, the callee, every caller, a type or a macro. Then
   test the guard: right operator, right bound, right value, on every path?
3. **What happens if nothing stops it?** Follow the value to its first harmful use. No harmful use
   means harmless.
4. **Who can cause it?** Untrusted input, a caller of the public API, or nobody.

Label it: `real`, `guarded` (name the guard), `harmless` (say why) or `unclear` (say what is missing).
Give a confidence and argue the opposite once before you settle. Never label `guarded` without
naming the exact guard, or `real` without naming the harmful use.

This is a review, not exploit work: don't write inputs that trigger it.
