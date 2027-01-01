"""Pair the parts of a function before a fix with the same parts after it."""

from collections import defaultdict
from difflib import SequenceMatcher


def pair(before, after, *keys, move=1):
    """Which item of `before` each item of `after` is: {index in after: index in before}.

    Order and neighbours decide between equal items, like in a diff. The first key is the
    strictest; the next ones only pair what is left over in the same place, where the order may
    have changed. At the end, items with the same key that are left over anywhere were moved, and
    are paired too: with the first `move` keys, by default the first one. With the other keys that
    is a weaker claim, so it is only made if there is exactly one such item on each side.
    """
    pairs = {}
    _pair_range(before, after, (0, len(before)), (0, len(after)), keys, pairs)
    for n, key in enumerate(keys):
        _pair_rest(before, after, (0, len(before)), (0, len(after)), key, pairs, single=n >= move)
    return pairs


def _pair_rest(before, after, old, new, key, pairs, single=False):
    """Pair what is left over in these ranges, in order; with single only what is unambiguous."""
    used = set(pairs.values())
    left, found = defaultdict(list), defaultdict(list)
    for i in range(*old):
        if i not in used:
            left[key(before[i])].append(i)
    for j in range(*new):
        if j not in pairs:
            found[key(after[j])].append(j)
    for k, added in found.items():
        if not single or len(added) == len(left[k]) == 1:
            pairs.update(zip(added, left[k], strict=False))


def _pair_range(before, after, old, new, keys, pairs):
    if not keys or old[0] == old[1] or new[0] == new[1]:
        return
    key = keys[0]
    matcher = SequenceMatcher(None, [key(x) for x in before[slice(*old)]],
                              [key(x) for x in after[slice(*new)]], autojunk=False)
    i, j = old[0], new[0]
    for block in matcher.get_matching_blocks():  # the last block is empty, at the end
        start_i, start_j = old[0] + block.a, new[0] + block.b
        _pair_range(before, after, (i, start_i), (j, start_j), keys[1:], pairs)
        pairs.update({start_j + k: start_i + k for k in range(block.size)})
        i, j = start_i + block.size, start_j + block.size
    if len(keys) == 1:
        _pair_rest(before, after, old, new, key, pairs)
