import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from sys import getrefcount
from threading import Barrier, local
from unittest.mock import patch

from wirebridge.model import (
    CachePolicy, FieldSpec, FieldType, HeuristicBinding, Packet, PreferenceKind,
    PreferenceSpec, ProtocolSpec, Result, ResultField, StateScope,
)
from wirebridge.runtime import CALLBACK, FAILURE, INVALID, OK, REJECT, Runtime

CAPTURE = StateScope.CAPTURE
CONVERSATION = StateScope.CONVERSATION
FRAME = StateScope.FRAME
P = Packet(b"ab", number=1)
CACHE = CachePolicy(enabled=True)
PREFS = (
    PreferenceSpec("flag", "Flag", PreferenceKind.BOOL, True),
    PreferenceSpec("size", "Size", PreferenceKind.UINT, 7),
    PreferenceSpec("label", "Label", PreferenceKind.STRING, "test"),
    PreferenceSpec("port", "Port", PreferenceKind.PORT, 1234, table="udp.port"),
)


def spec(dissect, name="demo", **options):
    return ProtocolSpec(name.title(), name.upper(), name, dissect, **options)


def accept(info=""):
    return Result(accepted=True, consumed=1, info=info)


def count(packet):
    state = packet.state
    values = []
    for scope in (CAPTURE, CONVERSATION, FRAME):
        value = int(state.get(scope, "n") or b"0") + 1
        state.set(scope, "n", str(value).encode())
        values.append(str(value))
    saved = state.saved_frame("n")
    return accept(f"{'/'.join(values)}:{state.replay}:{saved.decode() if saved else '-'}")


class RuntimeTests(unittest.TestCase):
    def batch(self, runtime, packet=P, id=0, heuristic=-1):
        status, batch = runtime.dispatch(id, heuristic, packet)
        self.assertEqual(status, OK)
        return batch

    def test_invalid_inputs_and_callback_failures(self):
        calls = []

        def decode(p):
            calls.append(p.number)
            if p.number == 1:
                raise SystemExit(1)
            if p.number == 2:
                return Result(accepted=True, consumed=3)
            return accept()

        rt = Runtime((spec(decode, cache=CACHE),))
        for slot, heuristic in ((-1, -1), (1, -1), (False, -1), (0, -2), (0, 0)):
            self.assertEqual(rt.dispatch(slot, heuristic, P), (INVALID, None))
        for p in (replace(P, reported_length=-1), replace(P, src="a\0b"),
                  replace(P, can_desegment=True, reported_length=4)):
            self.assertEqual(rt.dispatch(0, -1, p), (INVALID, None))
        for _ in range(2):
            self.assertEqual(rt.dispatch(0, -1, P), (CALLBACK, None))
            self.assertEqual(rt.dispatch(0, -1, replace(P, number=2)), (INVALID, None))
        self.assertEqual(self.batch(rt, replace(P, number=3))[1], "DEMO")
        self.assertEqual(calls, [1, 2, 1, 2, 3])

    def test_heuristic_matches_bypass_cache_and_never_see_state(self):
        probes = []
        decodes = []

        def match(p):
            probes.append((p.state, p.preferences["size"]))
            if p.number == 2:
                raise KeyboardInterrupt
            if p.number == 3:
                return 1
            return p.number == 1

        def decode(p):
            decodes.append(p.state is not None)
            return accept(str(p.preferences["size"]))

        for stateful in (False, True):
            rt = Runtime((spec(decode, heuristics=(HeuristicBinding("udp", "candidate", match),),
                               stateful=stateful, cache=CACHE, preferences=PREFS),))
            for n, status in ((4, REJECT), (2, CALLBACK), (3, INVALID)):
                self.assertEqual(rt.dispatch(0, 0, replace(P, number=n)), (status, None))
            for index in (-1, 0, 0, -1):
                self.assertEqual(self.batch(rt, heuristic=index)[2], "7")
        self.assertEqual(probes, [(None, 7)] * 10)
        self.assertEqual(decodes, [False] * 3 + [True] * 4)

    def test_cache_key_includes_all_packet_inputs(self):
        calls = 0

        def decode(p):
            nonlocal calls
            calls += 1
            return accept(str(calls))

        rt = Runtime((spec(decode, cache=CACHE),))
        base = replace(P, layers=("ip", "udp"), has_ports=True, src_port=1, dst_port=2)
        variants = [dict(number=2), dict(data=b"ac"), dict(data=b"a"), dict(src="s"),
                    dict(dst="d"), dict(src_port=2), dict(dst_port=3), dict(has_ports=False),
                    dict(layers=("ipu", "dp")), dict(layers=("udp", "ip")), dict(visited=True),
                    dict(reported_length=10), dict(selector=1), dict(string_selector="name"),
                    dict(buffer_offset=2), dict(can_desegment=True), dict(conversation_id=1),
                    dict(protocol_layer=1)]
        for n, options in enumerate([{}, *variants], start=1):
            for _ in range(2):
                self.assertEqual(self.batch(rt, replace(base, **options))[2], str(n))
            self.assertEqual(self.batch(rt, base)[2], "1")

    def test_declines_and_unsafe_identities(self):
        calls = []

        def decline(p):
            calls.append(p.data)
            return Result(info="not published")

        for enabled in (False, True):
            rt = Runtime((spec(decline, cache=CachePolicy(enabled)),))
            calls.clear()
            for p in (P, replace(P, number=0), replace(P, buffer_offset=-1), Packet(b"", number=1)):
                for _ in range(2):
                    self.assertEqual(rt.dispatch(0, -1, p), (REJECT, None))
            self.assertEqual(len(calls), 7 if enabled else 8)

    def test_entry_and_byte_eviction(self):
        calls = []

        def decode(p):
            calls.append(p.number)
            return accept()

        for policy, payload, expected in (
            (CachePolicy(True, 2, 65536), b"x", [1, 2, 3, 2]),
            (CachePolicy(True, 3, 8192), bytes(6000), [1, 2, 1, 3, 1, 2]),
            (CachePolicy(True, 3, 8192), bytes(8192), [1, 1, 2, 1, 3, 1, 2]),
        ):
            rt = Runtime((spec(decode, cache=policy),))
            calls.clear()
            for n in (1, 1, 2, 1, 3, 1, 2):
                self.batch(rt, Packet(payload, number=n))
            self.assertEqual(calls, expected)

    def test_capture_storage_does_not_retain_source_buffers(self):
        rt = Runtime((spec(lambda p: accept(), cache=CACHE), spec(count, "counter", stateful=True)))
        packet = Packet(bytes(4096), number=1)
        refs = getrefcount(packet.data)
        for slot in (0, 1, 0, 1):
            self.batch(rt, packet, id=slot)
            self.assertEqual(getrefcount(packet.data), refs)

    def test_oversized_result_does_not_displace_cached_entries(self):
        calls = []

        def decode(p):
            calls.append(p.number)
            return accept("x" * 4096 if p.number == 2 else "")

        rt = Runtime((spec(decode, cache=CachePolicy(True, 2, 4096)),))
        for number in (1, 2, 2, 1):
            self.batch(rt, replace(P, number=number))
        self.assertEqual(calls, [1, 2, 2])

    def test_packed_snapshot_and_protocol_local_slots(self):
        fields = [ResultField(7, 0, 1)]
        first = FieldSpec(7, "First", "aa.first", FieldType.UINT8)
        second = FieldSpec(8, "Other", "bb.other", FieldType.UINT8)
        rt = Runtime((
            spec(lambda p: Result(True, 1, fields=fields), "aa", cache=CACHE, fields=(first,)),
            spec(lambda p: Result(True, 1, fields=fields), "bb", cache=CACHE,
                 fields=(second, replace(first, filter="bb.first"))),
        ))
        self.assertEqual(self.batch(rt)[5][0][:3], (0, 0, 1))
        fields[:] = [ResultField(7, 1, 1)]
        self.assertEqual(self.batch(rt, id=1)[5][0][:3], (1, 1, 1))
        self.assertEqual(self.batch(rt)[5][0][:3], (0, 0, 1))

    def test_preference_validation_and_generation_isolation(self):
        snapshots = []

        def decode(p):
            snapshots.append(p.preferences)
            return accept(p.preferences["label"])

        rt = Runtime(tuple(spec(decode, name, preferences=PREFS, cache=CACHE) for name in ("aa", "bb")))
        self.assertEqual(self.batch(rt)[2], "test")
        self.batch(rt, id=1)
        defaults = (True, 7, "test", 1234)
        self.assertEqual(tuple(snapshots[0].values()), defaults)
        with self.assertRaises(TypeError):
            snapshots[0]["size"] = 9
        rt.preferences(0, defaults)
        with self.assertRaises(ValueError):
            rt.preferences(-1, defaults)
        for values in ((), (1, 7, "a", 2), (False, True, "a", 1), (False, -1, "a", 0),
                       (False, 2**32, "a", 1), (False, 1, "a\0b", 2), (False, 1, "é" * 2049, 1),
                       (False, 1, b"bad", 1), (False, 1, "a", True), (False, 1, "a", 65536)):
            with self.assertRaises((TypeError, ValueError)):
                rt.preferences(0, values)
        self.assertEqual(self.batch(rt)[2], "test")
        self.assertEqual(len(snapshots), 2)
        updated = (False, 2**32 - 1, "new", 0)
        rt.preferences(0, updated)
        self.assertEqual(self.batch(rt)[2], "new")
        self.assertEqual(tuple(snapshots[0].values()), defaults)
        self.assertEqual(tuple(snapshots[-1].values()), updated)
        self.assertEqual(self.batch(rt, id=1)[2], "test")
        self.assertEqual(len(snapshots), 3)
        rt.reset()
        self.assertEqual(self.batch(rt)[2], "new")
        self.assertEqual(self.batch(rt, id=1)[2], "test")
        self.assertEqual(len(snapshots), 5)

    def test_in_flight_generation_cannot_refill_active_cache(self):
        calls = 0

        def decode(p):
            nonlocal calls
            calls += 1
            if calls == 1:
                rt.preferences(0, (True, 7, "changed", 1234))
            elif calls == 2:
                rt.reset()
            return accept(f"{calls}:{p.preferences['label']}")

        rt = Runtime((spec(decode, preferences=PREFS, cache=CACHE),))
        self.assertEqual([self.batch(rt)[2] for _ in range(4)],
                         ["1:test", "2:changed", "3:changed", "3:changed"])

    def test_state_identity_scopes_and_two_pass_replay(self):
        rt = Runtime(tuple(spec(count, name, stateful=True, cache=CACHE, preferences=PREFS)
                           for name in ("aa", "bb")))
        self.assertEqual(rt.dispatch(0, -1, Packet(b"a")), (INVALID, None))
        packets = [P, replace(P, buffer_offset=1), replace(P, protocol_layer=1),
                   replace(P, selector=1), replace(P, string_selector="key"),
                   replace(P, reported_length=3), replace(P, buffer_offset=-1),
                   replace(P, buffer_offset=-1, data=b"ac")]
        for i, p in enumerate(packets, start=1):
            self.assertEqual(self.batch(rt, p)[2], f"{i}/{i}/{i}:False:-")
        self.assertEqual(self.batch(rt, replace(P, number=8, conversation_id=1, visited=True))[2],
                         "9/1/1:False:-")
        self.assertEqual(self.batch(rt, replace(P, number=2))[2], "10/9/1:False:-")
        self.assertEqual(self.batch(rt, replace(P, conversation_id=1))[2], "11/2/9:False:-")
        for i, p in enumerate(packets, start=1):
            self.assertEqual(self.batch(rt, replace(p, visited=True))[2], f"{i}/{i}/{i}:True:{i}")
        self.assertEqual(self.batch(rt, replace(P, number=3))[2], "12/10/1:False:-")
        self.assertEqual(self.batch(rt, id=1)[2], "1/1/1:False:-")
        rt.preferences(0, (True, 7, "test", 1234))
        self.assertEqual(self.batch(rt)[2], "1/1/1:True:1")
        rt.preferences(0, (False, 7, "test", 1234))
        self.assertEqual(self.batch(rt)[2], "1/1/1:False:-")
        self.assertEqual(self.batch(rt, id=1)[2], "1/1/1:True:1")

    def test_rollback_and_incomplete_tcp(self):
        retained = []

        def decode(p):
            retained.append(p.state)
            result = count(p)
            if p.number == 1:
                return Result()
            if p.number == 2:
                raise KeyboardInterrupt
            if p.number == 3:
                return replace(result, consumed=10)
            if p.number in (4, 5):
                return replace(result, consumed=2, desegment_length=1, desegment_offset=p.number - 4)
            return result

        rt = Runtime((spec(decode, stateful=True),))
        for n, status in enumerate((REJECT, CALLBACK, INVALID), start=1):
            self.assertEqual(rt.dispatch(0, -1, replace(P, number=n)), (status, None))
        for n in (4, 4, 5):
            self.assertEqual(self.batch(rt, replace(P, number=n, can_desegment=True))[2], "1/1/1:False:-")
        self.assertEqual(self.batch(rt, replace(P, number=6))[2], "2/2/1:False:-")
        for state in retained:
            with self.assertRaises(RuntimeError):
                state.set(FRAME, "k", b"stale")
            with self.assertRaises(RuntimeError):
                state.get(FRAME, "k")

    def test_empty_values_deletes_and_original_frame_annotations(self):
        observations = []

        def decode(p):
            s = p.state
            before = s.get(FRAME, "a")
            if p.selector == 1:
                s.delete(FRAME, "a")
            else:
                s.set(FRAME, "a", b"replay" if s.replay else b"")
            observations.append((before, s.get(FRAME, "a"), s.saved_frame("a")))
            return accept()

        rt = Runtime((spec(decode, stateful=True),))
        for selector in (0, 1, 0, 1, 2):
            self.batch(rt, replace(P, selector=selector))
        self.assertEqual(observations, [(None, b"", None), (b"", None, None), (None, b"replay", b""),
                                        (b"", None, None), (None, b"", None)])

    def test_state_limits(self):
        def decode(p):
            s = p.state
            for key in ("", "bad\0key", "é" * 2049, "\ud800", b"key"):
                with self.assertRaises((ValueError, TypeError)):
                    s.set(CAPTURE, key, b"data")
            for value in (None, bytes(4097), bytearray(2), "str"):
                with self.assertRaises((ValueError, TypeError)):
                    s.set(FRAME, "value", value)
            with self.assertRaises(TypeError):
                s.delete(0, "key")
            s.set(FRAME, "é" * 2048, bytes(4096))
            for n in range(4095):
                s.delete(CAPTURE, str(n))
            s.set(CAPTURE, "0", b"\0\xff")
            with self.assertRaises(ValueError):
                s.set(CONVERSATION, "0", b"too many")
            return accept(s.get(CAPTURE, "0").hex())

        self.assertEqual(self.batch(Runtime((spec(decode, stateful=True),)))[2], "00ff")

    def test_history_budget_is_atomic_and_does_not_evict_replays(self):
        def decode(p):
            before = p.state.get(CAPTURE, "é")
            if p.number == 1:
                p.state.set(CAPTURE, "é", b"one")
            elif p.number == 2:
                p.state.delete(CAPTURE, "é")
            return accept(f"{before!r}:{p.state.replay}")

        rt = Runtime((spec(decode, stateful=True),))
        first = replace(P, string_selector="é")
        # One write and one read-only input fit exactly, but not a delete.
        with patch("wirebridge.state._MAX_HISTORY", 128 + 2 + 128 + 2 + 3 + 128):
            self.assertEqual(self.batch(rt, first)[2], "None:False")
            self.assertEqual(rt.dispatch(0, -1, replace(P, number=2)), (FAILURE, None))
            self.assertEqual(self.batch(rt, replace(P, number=3))[2], "b'one':False")
            self.assertEqual(rt.dispatch(0, -1, replace(P, number=4)), (FAILURE, None))
            self.assertEqual(self.batch(rt, first)[2], "None:True")
            rt.reset()
            self.assertEqual(self.batch(rt, first)[2], "None:False")

    def test_reset_during_callback_and_repeated_reloads(self):
        def decode(p):
            result = count(p)
            if p.number == 1:
                rt.reset()
            return result

        rt = Runtime((spec(decode, stateful=True),))
        for _ in range(100):
            self.assertEqual(self.batch(rt)[2], "1/1/1:False:-")
            self.assertEqual(self.batch(rt, replace(P, number=2))[2], "1/1/1:False:-")
            self.assertEqual(self.batch(rt, replace(P, number=2))[2], "1/1/1:True:1")
            rt.reset()

    def test_concurrent_commits_and_duplicate_observations(self):
        gate = Barrier(12, timeout=5)
        worker = local()

        def decode(p):
            result = count(p)
            if p.number <= 6 and not hasattr(worker, "started"):
                worker.started = True
                gate.wait()
            return result

        rt = Runtime((spec(decode, stateful=True),))
        with ThreadPoolExecutor(max_workers=12) as pool:
            jobs = [pool.submit(rt.dispatch, 0, -1, replace(P, number=i % 6 + 1)) for i in range(12)]
            results = [job.result() for job in jobs]
        self.assertEqual([r[0] for r in results], [OK] * 12)
        for i in range(6):
            self.assertEqual(results[i][1][2].split(":")[0], results[i + 6][1][2].split(":")[0])
        self.assertEqual(self.batch(rt, replace(P, number=7))[2], "7/7/1:False:-")

    def test_reentrant_contention_is_bounded(self):
        attempts = []

        def decode(p):
            result = count(p)
            if p.number == 1 and len(attempts) < 100:
                attempts.append(rt.dispatch(0, -1, replace(P, number=len(attempts) + 2))[0])
            return result

        rt = Runtime((spec(decode, stateful=True),))
        self.assertEqual(rt.dispatch(0, -1, P), (FAILURE, None))
        self.assertEqual(attempts, [OK] * 64)
        self.assertEqual(self.batch(rt, replace(P, number=100))[2], "65/65/1:False:-")
