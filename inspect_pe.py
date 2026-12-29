"""核对两份历史工件和一次新冷编译。旧程序只读，不执行，不输出原路径。"""
import hashlib
import json
import os
import re
import struct
import time
import uuid
import zipfile
from pathlib import Path


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verified(name, digest):
    with open(name, "rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == digest
    return zipfile.ZipFile(name)


def layout(data):
    def u32(i):
        return struct.unpack_from("<I", data, i)[0]

    pe = u32(60)
    assert data[:2] == b"MZ" and data[pe:pe+6] == b"PE\0\0\x64\x86"
    count = struct.unpack_from("<H", data, pe+6)[0]
    opt = pe + 24
    assert data[opt:opt+2] == b"\x0b\x02" and 0 < count <= 96
    start = opt + struct.unpack_from("<H", data, pe+20)[0]
    debug, length = struct.unpack_from("<II", data, opt+112+8*6)
    sections = {}
    debug_pos = None
    for i in range(start, start + count*40, 40):
        name, _, va, size, pos = struct.unpack_from("<8sIIII", data, i)
        name = name.rstrip(b"\0").decode("ascii")
        assert name not in sections and pos + size <= len(data)
        if size:
            sections[name] = dict(offset=pos, size=size, rva=va, sha256=sha(memoryview(data)[pos:pos+size]))
        if va <= debug < va + size:
            debug_pos = pos + debug - va
    assert ".text" in sections and ".rdata" in sections and debug_pos is not None
    info = dict(sha256=sha(data), size=len(data), sections=sections,
                coff=dict(offset=pe+8, value=u32(pe+8)), checksum=dict(offset=opt+64, value=u32(opt+64)), debug=[])
    for i in range(debug_pos, debug_pos + length, 28):
        kind, n, _, pos = struct.unpack_from("<4I", data, i+12)
        assert pos+n <= len(data)
        entry = dict(kind=kind, offset=i, stamp=u32(i+4), blob=pos, size=n, sha256=sha(data[pos:pos+n]))
        if kind == 2:
            assert data[pos:pos+4] == b"RSDS"
            info["codeview"] = str(uuid.UUID(bytes_le=data[pos+4:pos+20])) + ":" + str(u32(pos+20))
            entry["path_sha256"] = sha(data[pos+24:pos+n])
        info["debug"].append(entry)
    assert info.get("codeview")
    paths = re.findall(rb"(?:cm-cold-cargo|\.cargo)[\\/](?:registry[\\/]src|git[\\/]checkouts)[\\/][a-zA-Z0-9_.+\\/-]+?\.rs", data)
    info["dependencies"] = dict(count=len(paths), sha256=sha(b"\0".join(sorted(paths))))
    return info


def compare(a, b, left, right):
    sections = left["sections"]
    by_section, sample = {}, []
    total = 0
    cutoff = int(time.time())
    for block in range(0, min(len(a), len(b)), 65536):
        end = min(block+65536, len(a), len(b))
        x, y = a[block:end], b[block:end]
        if x == y:
            continue
        for i, (v, w) in enumerate(zip(x, y), block):
            if v == w:
                continue
            total += 1
            name = next((k for k, s in sections.items() if s["offset"] <= i < s["offset"]+s["size"]), "header-or-gap")
            by_section[name] = by_section.get(name, 0) + 1
            if sample and sample[-1]["offset"]+sample[-1]["length"] == i:
                sample[-1]["length"] += 1
            elif len(sample) < 256:
                sample.append(dict(section=name, offset=i, length=1))
    for row in sample:
        i, n = row["offset"], row["length"]
        if n <= 8:
            row.update(old=a[i:i+n].hex(), new=b[i:i+n].hex())
        for j in range(max(0, i-3), min(i+1, len(a)-3, len(b)-3)):
            u = int.from_bytes(a[j:j+4], "little")
            v = int.from_bytes(b[j:j+4], "little")
            if 1798494153 <= u <= 1798500166 and 1798530900 <= v <= cutoff:
                row["unix_seconds"] = dict(offset=j, old=u, new=v)
    return dict(different_bytes=total, by_section=by_section, length_delta=len(b)-len(a),
                sampled=sample, covered_bytes=sum(r["length"] for r in sample),
                equal_sections=[k for k, v in sections.items() if v == right["sections"].get(k)])


with verified("original.zip", "d58393f87a20537b32b07b027f2c6799a130ab1a5a0525bd6e4c9dff982e1357") as z:
    assert z.namelist().count("host.bin") == 1 and z.getinfo("host.bin").file_size == 388194304
    old = z.read("host.bin")
    record = json.loads(z.read("programs.json"))
    h = record["programs"]["host"]
    assert int(record["run_id"]) == 52391693079 and int(record["attempt"]) == 1
    assert record["plan"]["source"]["sha"] == "33b4fc14bc91fc1a405ab519abbc10a0ef42417c"
    assert sha(old) == h["sha256"] == "d3510ab06424e3f9d359132f40cb67d93ea47a6b67edf0618861821f990d16cb"
with verified("previous.zip", "44b4a0bbb02213264647510d7e29c94696b8c89ad07a4b36b702db97a52955eb") as z:
    accepted = json.loads(z.read("measured.json"))
    prior = json.loads(z.read("cache-report.json"))
    assert accepted["run"] == 52466151976 and accepted["attempt"] == 1
    assert accepted["worker"] == "6bf7bb3ade967c6e704eb6e8d310164b1d9ea188" and accepted["source"] == os.environ["CM_SOURCE"]
    assert accepted["measured"]["program"]["sha256"] == prior["programs"]["host"]["sha256"] == "2e93fb90c245e0b6552383a5bc323306f66a67a7e343cb5399adb526bb7dfa2d"

target = Path("../cm/target")
current = json.loads((target/"cache-report.json").read_bytes())
new = (target/"upstream/codex/codex-rs/target/x86_64-pc-windows-msvc/release/cm.exe").read_bytes()
assert sha(new) == current["programs"]["host"]["sha256"] == current["host_symbols"]["program"]["sha256"]
assert current["sha"] == prior["sha"] == os.environ["CM_SOURCE"] and os.environ["CM_TEST_COLD"] == "true"
assert current["cache_write"] is False and current["transfers"]["recovered_bytes"] == 0
assert current["compile_counts"]["host"] == 1 and current["programs"]["host"]["action"] == "compiled"
compiler, = [r for r in current["compiler_runs"] if "host" in r["units"]]
assert compiler["exit"] == 0 and compiler["cargo_build_jobs"] == int(os.environ["CARGO_BUILD_JOBS"])
fingerprint = h["fingerprint"]
assert prior["programs"]["host"]["fingerprint"] == fingerprint["digest"] and sha(old) != prior["programs"]["host"]["sha256"]
assert prior["build_inputs"]["host"]["inputs"] == fingerprint["inputs"]
left, right = layout(old), layout(new)
assert right["codeview"].lower() == current["host_symbols"]["identity"].lower()
diff = compare(old, new, left, right)
assert (diff["different_bytes"] == 0 and not diff["length_delta"]) == (left["sha256"] == right["sha256"])
result = dict(source=current["sha"], run=int(os.environ["GITHUB_RUN_ID"]), attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]),
              worker=os.environ["GITHUB_SHA"], original=left, current=right, previous=accepted, diff=diff,
              prior_codeview=prior["host_symbols"]["identity"], fingerprint=fingerprint["digest"],
              same_fingerprint=current["programs"]["host"]["fingerprint"] == fingerprint["digest"],
              changed_inputs=sorted(k for k in fingerprint["inputs"].keys() | current["build_inputs"]["host"]["inputs"].keys()
                                    if fingerprint["inputs"].get(k) != current["build_inputs"]["host"]["inputs"].get(k)))
Path("diff.json").write_text(json.dumps(result, indent=2))
