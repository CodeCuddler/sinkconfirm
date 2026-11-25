"""Shared test helpers: run the engine / full record pipeline on a code string in-process."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sinkaudit import tables as T
from sinkaudit.analysis import Analysis, Obs, probe_counts
from sinkaudit.parser import make_source
from sinkaudit.report import build_records, verdict, classify
from sinkaudit.taint import Engine


def fresh_tables():
    T.install_defaults()
    T.FIRST_PARTY_GLOBS[:] = []
    T.THIRD_PARTY_GLOBS[:] = []
    T.THIRD_PARTY_SIGS[:] = []
    T.SPLIT_LIBS = False


def observe(code, jquery=False, rel="t.js", by_name=True):
    """Return the engine's raw SinkObservations as (label, tainted, guards, line, unit)."""
    fresh_tables()
    src = make_source(rel, code, by_name=by_name)
    if jquery:
        src.has_jquery = True
    eng = Engine(src).run()
    return [(o.sink.label, bool(o.value.marks), tuple(g.name for g in o.value.guards),
             o.loc.line, o.loc.unit, eng.obs_root.get(i).label if eng.obs_root.get(i) else None)
            for i, o in enumerate(eng.observations)]


def sink_labels(code, jquery=False):
    return sorted(o[0] for o in observe(code, jquery))


def tainted_sinks(code, jquery=False):
    return sorted(o[0] for o in observe(code, jquery) if o[1])


def records(code, jquery=False, rel="t.js", by_name=True):
    """Full pipeline -> finding + input records (as the report layer produces them)."""
    fresh_tables()
    src = make_source(rel, code, by_name=by_name)
    if jquery:
        src.has_jquery = True
    probe_counts(src)
    eng = Engine(src).run()
    an = Analysis(label="A", name=rel)
    an.sources.append(_meta(src))
    for oid, o in enumerate(eng.observations):
        from sinkaudit.analysis import scope_recovery
        is_opaque = eng.obs_opaque.get(oid, False)
        no_source = eng.obs_root.get(oid) is None
        rec = scope_recovery(src, o.loc, o.receiver) if (is_opaque or no_source) else {}
        an.obs.append(Obs(o.sink.label, o.sink.contexts, o.sink.impact, o.sink.family, o.sink.note,
                          o.loc, tuple(sorted(o.value.marks, key=lambda m: m.key)), o.value.guards,
                          eng.obs_chain.get(oid, []), eng.obs_root.get(oid),
                          eng.obs_conf.get(oid, "high"), o.receiver,
                          is_opaque, eng.obs_opaque_via.get(oid, ()), rec,
                          tuple(sorted(src.frameworks))))
    an.inputs = list(eng.inputs)
    f, i = build_records(an, set())
    return f, i


def _meta(src):
    from sinkaudit.analysis import _meta as m
    return m(src)


def find(code, sink_substr=None, **kw):
    f, _ = records(code, **kw)
    if sink_substr:
        f = [r for r in f if sink_substr in r["sink"]]
    return f
