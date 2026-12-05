import copy

from pq_reference import *


def expect_fail(fn, reason):
    try:
        fn()
    except VerifyError as e:
        assert str(e) == reason, f"erwartet {reason}, bekommen {e}"
        return
    raise AssertionError(f"haette mit {reason} scheitern muessen")


def test_keccak_vectors():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    # Mehrblock-Eingabe (> 136 Byte) darf nicht mit Einzelblock-Pfad kollidieren
    assert keccak256(b"a" * 200) != keccak256(b"a" * 136)


def setup(depth=3):
    seed = bytes.fromhex("11" * 32)
    levels = build_tree(seed, depth)
    root = levels[-1][0]
    hub, project = bytes.fromhex("aa" * 20), bytes.fromhex("bb" * 20)
    return seed, levels, root, hub, project


def test_valid_signature_all_keys():
    seed, levels, root, hub, project = setup()
    used = set()
    for k in range(8):
        action = keccak256(b"setAdmin" + bytes([k]))
        d = message_digest(56, hub, project, action, k)
        verify(root, used, d, sign(seed, levels, k, d))
    assert used == set(range(8))


def test_tampered_action_rejected():
    seed, levels, root, hub, project = setup()
    d = message_digest(56, hub, project, keccak256(b"A"), 0)
    sig = sign(seed, levels, 0, d)
    d_other = message_digest(56, hub, project, keccak256(b"B"), 0)
    expect_fail(lambda: verify(root, set(), d_other, sig), "BadSignature")


def test_wrong_chain_hub_project_rejected():
    seed, levels, root, hub, project = setup()
    action = keccak256(b"A")
    sig = sign(seed, levels, 0, message_digest(56, hub, project, action, 0))
    for args in [(1, hub, project), (56, bytes.fromhex("cc" * 20), project), (56, hub, bytes.fromhex("cc" * 20))]:
        d = message_digest(args[0], args[1], args[2], action, 0)
        expect_fail(lambda: verify(root, set(), d, sig), "BadSignature")


def test_replay_rejected():
    seed, levels, root, hub, project = setup()
    d = message_digest(56, hub, project, keccak256(b"A"), 2)
    sig = sign(seed, levels, 2, d)
    used = set()
    verify(root, used, d, sig)
    expect_fail(lambda: verify(root, used, d, sig), "KeyAlreadyUsed")


def test_flipped_bits_rejected():
    seed, levels, root, hub, project = setup()
    d = message_digest(56, hub, project, keccak256(b"A"), 1)
    sig = sign(seed, levels, 1, d)
    for field in ("revealed", "other", "proof"):
        bad = copy.deepcopy(sig)
        bad[field][0] = bytes([bad[field][0][0] ^ 1]) + bad[field][0][1:]
        expect_fail(lambda: verify(root, set(), d, bad), "BadSignature")


def test_index_tricks_rejected():
    seed, levels, root, hub, project = setup()
    d = message_digest(56, hub, project, keccak256(b"A"), 1)
    sig = sign(seed, levels, 1, d)
    bad = dict(sig, index=9)  # ausserhalb 2**3
    expect_fail(lambda: verify(root, set(), d, bad), "BadIndex")
    d0 = message_digest(56, hub, project, keccak256(b"A"), 0)
    bad = dict(sig, index=0)  # Signatur fuer Index 1 als Index 0 ausgeben
    expect_fail(lambda: verify(root, set(), d0, bad), "BadSignature")


def test_truncated_or_inner_node_as_leaf_rejected():
    seed, levels, root, hub, project = setup()
    d = message_digest(56, hub, project, keccak256(b"A"), 0)
    sig = sign(seed, levels, 0, d)
    short = dict(sig, proof=sig["proof"][:-1])  # kuerzerer Pfad => anderer Baum
    expect_fail(lambda: verify(root, set(), d, short), "BadSignature")


def test_key_reuse_leaks_but_second_message_not_forgeable_alone():
    """Zeigt, warum der Contract den Schluessel nach EINER Nutzung sperrt: zwei Signaturen mit demselben
    Schluessel legen mehr Geheimnisse offen. Mit einer Signatur allein kann ein Angreifer keine andere Nachricht faelschen."""
    seed, levels, root, hub, project = setup()
    d1 = message_digest(56, hub, project, keccak256(b"A"), 0)
    sig1 = sign(seed, levels, 0, d1)
    known = {(i, bit(d1, i)) for i in range(256)}
    d2 = message_digest(56, hub, project, keccak256(b"B"), 0)
    missing = sum(1 for i in range(256) if (i, bit(d2, i)) not in known)
    assert missing > 64, "Angreifer koennte Nachricht B nicht ohne unbekannte Geheimnisse signieren"


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("ok  ", t.__name__)
    print(f"{len(tests)} Tests bestanden")
