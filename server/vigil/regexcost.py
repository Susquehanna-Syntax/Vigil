"""The worst case of matching a regular expression, worked out beforehand.

Python has no match timeout and holds every other thread while it matches, so a
pattern a person wrote is judged before it is stored."""
import math
import re
from re import _constants as sre
from re import _parser

#: The most rounds a repeat inside another, and a repeat's minimum, may have.
_COMBINATIONS = 16
_REPEATS = 1000
NEVER = float("inf")


def regex_cost(pattern: str, text: int) -> float:
    """The most comparisons *pattern* can cost on *text* characters, infinite for
    one whose cost cannot be told. Only the parts of the language whose worst
    case can be worked out are known: text, character sets, anchors, groups,
    alternatives, repeats and a leading ``(?i)``. Check the length of *pattern*
    and that it compiles first."""
    simple = (sre.LITERAL, sre.NOT_LITERAL, sre.ANY, sre.IN, sre.AT)
    # The choices of each repeat that is inside no other. Every round of these
    # takes a character, so together they can only share out the one text.
    shared: list[int] = []

    def worst(nodes, outer):
        """Upper bounds for *nodes* inside *outer* repeats: the ways they can
        match, and the comparisons one way takes."""
        ways, steps = 1, 0
        for op, arg in nodes:
            if op in simple:
                steps += 1
            elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
                low, high, body = arg
                high = NEVER if high == sre.MAXREPEAT else high
                if low * outer > _REPEATS or (high > 1 and body.getwidth()[0] == 0):
                    return NEVER, NEVER
                if low != high:
                    if outer > 1 and outer * high > _COMBINATIONS:
                        return NEVER, NEVER
                    rounds = min(high, text) - min(low, text) + 1
                    if outer == 1 and high > 1:
                        shared.append(rounds)
                    else:
                        ways *= rounds ** outer
                more, each = worst(body, outer * max(high, 1))
                ways *= more
                # Beyond its minimum, every further round is a way of its own.
                steps += each * max(low, 1)
            elif op is sre.BRANCH:
                if outer <= _COMBINATIONS:
                    ways *= len(arg[1]) ** outer
                elif _branches_overlap(arg[1]):
                    return NEVER, NEVER
                for branch in arg[1]:
                    more, each = worst(branch, outer)
                    ways *= more
                    steps += each
            elif op is sre.SUBPATTERN and not arg[1] and not arg[2]:
                more, each = worst(arg[3], outer)
                ways *= more
                steps += each
            else:
                return NEVER, NEVER
        return ways, steps

    tree = _parser.parse(pattern)
    if tree.state.flags & ~(re.UNICODE | re.IGNORECASE):
        return NEVER
    if not (len(tree) and tree[0] in ((sre.AT, sre.AT_BEGINNING), (sre.AT, sre.AT_BEGINNING_STRING))):
        shared.append(text + 1)  # what lies before the match is one more share
    ways, steps = worst(tree, 1)
    return ways * max(steps, 1) * min(math.prod(shared), math.comb(text + len(shared), len(shared)))


def _branches_overlap(branches) -> bool:
    """Could two alternatives start on the same text? Only plain words that do
    not begin one another are known not to, and they are compared as ``(?i)``
    would: outside ASCII it holds more letters alike than their cases."""
    words = []
    for branch in branches:
        if any(op is not sre.LITERAL or arg > 127 for op, arg in branch):
            return True
        words.append("".join(chr(arg) for _, arg in branch).lower())
    return any(left.startswith(right) for i, left in enumerate(words)
               for j, right in enumerate(words) if i != j)
