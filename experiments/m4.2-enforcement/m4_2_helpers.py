"""Bind the inspected source-built loader to the three role runtimes."""

import json
from pathlib import Path



def evidence(probe_guest, directory, *, misbind=False, exchange=None):
    from probe import require
    parent = directory.parents[2] / "m40-build"
    candidates = sorted(parent.glob("*/probe.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    require(candidates, "run ./kuzelan m4.0 all first")
    selected = candidates[0]
    manifest = selected.with_name("manifest.json")
    from run import sha, sources
    require(json.loads(manifest.read_text())["sources"] == sources(), "stale M4.0 build")
    report = json.loads(selected.read_text())
    require(report["build_sha256"] == sha(manifest), "M4.0 probe and build differ")
    m3, m2_source, guest, before, inputs, manifest_hash = probe_guest.prepare_guest(selected.parent)
    require(manifest_hash == report["build_sha256"], "changed M4.0 inputs")
    import trial_image as trial
    import roles
    import guests
    import relay
    if misbind:
        import misbinding
    code = roles.checked(m2_source, directory)
    work = directory / "source-guest"
    work.mkdir()
    tools = guest(m2_source, work)
    clean = (work / "loader.img").read_bytes()
    require(trial.digest(clean) == report["baseline"]["loader_sha256"], "baseline changed")
    images = {(role, extra): guests.build(clean, code, role, report["baseline"]["proof"], extra)
              for role in guests.STORE for extra in (False, True)}
    require(all(trial.digest(image) == guests.PINS[role][int(extra)]
                for (role, extra), (image, _) in images.items()), "role image mismatch")
    trials = {role: guests.trials(directory, tools["command"], m2_source["ENV"], images, role)
              for role in guests.STORE}
    exchanges = (exchange or (misbinding.exercise if misbind else relay.exercise))(
        directory, tools["command"], m2_source["ENV"], images)
    require(before == m3["source_hashes"]() and inputs["sources"] == sources()
            and sha(manifest) == manifest_hash, "input changed during live run")
    return dict(m40_manifest_sha256=manifest_hash, images={role: guests.PINS[role] for role in guests.STORE},
                trials=trials, exchanges=exchanges)
