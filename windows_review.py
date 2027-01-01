"""只读取标准 Windows x64 构建库的指定作业，各组按派发顺序锁定。"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path("cm/xtask/src/ci").resolve()))
from environment import execution_inputs
from monitor import api
from nextest import digest, parse, passed
from performance import document, emit, paired, rust_intervals, service_times
from proof import decode
from retention import summary
from review import require
from timeline import intervals, job_times, timestamp

MAIN = "271b476b9fd194f3cf88adf6024bb7ce9abd0c80"
BASE = "44416c4bd7513d9fc2f9a6621ef50261a5531aa1"
CANDIDATE = "e8ee65f765c31723e39e02aa38b1b8348576d8cd"
WORKER = "fe38dfc2a30806de43330140025f9727d7510988"
REPO = "DS-Dev-Org/CM-build-windows-x64"
URL = f"repos/{REPO}/actions"
PAIRS = [
    [[{"id":53177236403,"created_at":"2027-01-01T18:00:58Z","jobs":[[164672549439,"2027-01-01T18:01:02Z","2027-01-01T18:01:29Z"],[164672740485,"2027-01-01T18:01:31Z","2027-01-01T18:02:06Z"]],"dispatch":[18416217579,"sha256:d839feed2a1e8bcaf221888c917e1cb4e82c5b252b5258eecac6b23d517749fb"]},53177365859],[{"id":53177215848,"created_at":"2027-01-01T18:00:49Z","jobs":[[164672487403,"2027-01-01T18:00:53Z","2027-01-01T18:01:29Z"],[164672745908,"2027-01-01T18:01:31Z","2027-01-01T18:02:06Z"]],"dispatch":[18416122778,"sha256:d14f5d551ce66de70e9194eb54b66582fad99e81d893b23f1eead29c70a4a01b"]},53177369875]],
    [[{"id":53177248876,"created_at":"2027-01-01T18:01:03Z","jobs":[[164672592784,"2027-01-01T18:01:08Z","2027-01-01T18:01:38Z"],[164672801049,"2027-01-01T18:01:39Z","2027-01-01T18:02:07Z"]],"dispatch":[18415579803,"sha256:f92617320a2159b63e4f9b7001eda5db764dde5a5528f1c40d8669b6658749e4"]},53177371927],[{"id":53177252105,"created_at":"2027-01-01T18:01:05Z","jobs":[[164672593795,"2027-01-01T18:01:23Z","2027-01-01T18:01:53Z"],[164672900529,"2027-01-01T18:01:55Z","2027-01-01T18:02:34Z"]],"dispatch":[18417225220,"sha256:a78166ce7b80f52068b7cf27e1ced9c3335630de5cfb162131698d6b65e43bdf"]},53177424083]],
    [[{"id":53177263973,"created_at":"2027-01-01T18:01:10Z","jobs":[[164672629149,"2027-01-01T18:01:14Z","2027-01-01T18:01:46Z"],[164672855721,"2027-01-01T18:01:48Z","2027-01-01T18:02:28Z"]],"dispatch":[18416384463,"sha256:f9c50cd1514b10d3941421f493f7596210bffaf566a65d803c39b63f30b307f3"]},53177409165],[{"id":53177264059,"created_at":"2027-01-01T18:01:10Z","jobs":[[164672625352,"2027-01-01T18:01:13Z","2027-01-01T18:01:46Z"],[164672857334,"2027-01-01T18:01:48Z","2027-01-01T18:02:22Z"]],"dispatch":[18416756839,"sha256:e413d4ffd6de439782e0c3d77b8303dabdf7487645f8f77e12b4539e8c7e6c1b"]},53177398066]],
    [[{"id":53177312292,"created_at":"2027-01-01T18:01:33Z","jobs":[[164672798060,"2027-01-01T18:01:39Z","2027-01-01T18:02:07Z"],[164672990846,"2027-01-01T18:02:10Z","2027-01-01T18:02:51Z"]],"dispatch":[18416404479,"sha256:af63532bce7e2d0e9cb6d2412df6625082b38c08373f9ed880ebb7cad75695fc"]},53177458237],[{"id":53177278589,"created_at":"2027-01-01T18:01:17Z","jobs":[[164672681835,"2027-01-01T18:01:42Z","2027-01-01T18:02:14Z"],[164673032614,"2027-01-01T18:02:32Z","2027-01-01T18:03:09Z"]],"dispatch":[18415994099,"sha256:82eab4db30936b03bfba18194fa01244172058a08b0c533c937f871a3afff779"]},53177489923]],
    [[{"id":53177322411,"created_at":"2027-01-01T18:01:39Z","jobs":[[164672814916,"2027-01-01T18:01:42Z","2027-01-01T18:02:21Z"],[164673075773,"2027-01-01T18:02:23Z","2027-01-01T18:02:56Z"]],"dispatch":[18416736329,"sha256:e1d32e52dcd790dcf3a3a8a819bd6b458dad38c6522d1c15bf2202c04f7317a0"]},53177467823],[{"id":53177321891,"created_at":"2027-01-01T18:01:38Z","jobs":[[164672813857,"2027-01-01T18:01:41Z","2027-01-01T18:02:13Z"],[164673023419,"2027-01-01T18:02:15Z","2027-01-01T18:02:56Z"]],"dispatch":[18416367174,"sha256:7e6049cf4c7ed0149884a74cc4a050273e374373f2fd007c2d9c264620ae5367"]},53177465493]],
]


def receipt(items, run, label, name):
    key = f"cm-{label}-{run['id']}-1"
    item, = [i for i in items if i["name"] == key]
    source = item["workflow_run"]
    require(not item["expired"] and source["id"] == run["id"] and source["head_sha"] == WORKER
            and source["head_branch"] == "ci-test" and 0 < item["size_in_bytes"] <= 8 << 20, key)
    raw = api(f"{URL}/artifacts/{item['id']}/zip", binary=True)
    return [item["id"], item["digest"]], decode(raw, item, name)


def stored_value(value):
    return json.loads(subprocess.check_output(["cm/target/debug/report_roundtrip"],
                      input=json.dumps(value, ensure_ascii=False, allow_nan=False).encode()))


def check_run(run_id, controller, sha):
    path = f"{URL}/runs/{run_id}"
    run = api(path)
    require(run["id"] == run_id and run["repository"]["full_name"] == REPO and run["run_attempt"] == 1
            and run["event"] == "workflow_dispatch" and run["head_sha"] == WORKER
            and run["head_branch"] == "ci-test" and run["path"] == ".github/workflows/build.yml"
            and run["conclusion"] == "success", "运行归属")
    jobs = api(path + "/attempts/1/jobs")["jobs"]
    job, = [j for j in jobs if j["conclusion"] != "skipped"]
    require(job["name"] == "verify" and job["conclusion"] == "success" and job["labels"] == ["windows-2025"]
            and job["head_sha"] == WORKER and all(j["name"] in ("verify", "native-smoke") for j in jobs), "作业")
    items = api(path + "/artifacts")["artifacts"]
    route, route_data = receipt(items, run, "route", "route.json")
    artifact, raw = receipt(items, run, "test-report", "cache-report.json")
    metrics, compact = receipt(items, run, "performance-worker", "summary.json")
    plan = route_data["plan"]
    require(plan["source"]["sha"] == raw["sha"] == sha and plan["source"] == raw["source"]
            and plan["dispatch"] == raw["dispatch"] == dict(sha=MAIN, run_id=controller["id"], attempt=1)
            and plan["worker"] == raw["worker"] and raw["worker"]["sha"] == WORKER
            and plan["reuse"] == raw["reuse"] == "rebuild" and plan["pipeline"] == "standard"
            and plan["stages"] == ["setup","compile","test","report"] and not plan["suites"]
            and raw["run_id"] == run_id and raw["attempt"] == 1 and plan["cache"]["write"] is False
            and raw["cache_write"] is False and all(v["status"] == "not_allowed" for v in raw["save"].values()),
            "派发和缓存边界")
    # 汇总由 Python 直接写出，worker 的完整报告由 Rust 解析后再写出。
    measured = document(raw, "worker")
    require(compact == summary(measured), "Python 汇总原件")
    stored = stored_value(measured)
    require(raw["performance"] == stored, "Rust 持久化原件")
    rate = measured["caches"]["sccache"]
    require(rate["requests"] > 0 and rate["rate"] == rate["hits"] / rate["requests"], "原始命中率")
    print("cache evidence", run_id, rate["hits"], rate["requests"], rate["rate"], stored["caches"]["sccache"]["rate"])
    test, = raw["rust_tests"]
    ev = test["evidence"]
    programs = raw["programs"]
    inputs = test["inputs"]
    require(raw["tests"] == "passed" and raw["required_stages_passed"] and test["starts"] == 1
            and test["retries"] == 0 and passed(test) and test["counts"]["passed"] == 249
            and test["counts"]["ignored"] == 10 and test["counts"]["unrun"] == 0
            and ev["junit"] == test["sha256"] and ev["workflow"] == WORKER and ev["repository"] == REPO
            and ev["run"] == str(run_id) and ev["attempt"] == "1" and ev["passed"] and ev["uuid"] == test["uuid"]
            and digest(test["selection"]) == inputs["selection"] and digest(inputs) == test["fingerprint"] == ev["execution"]
            and digest(ev) == test["evidence_sha256"], "测试执行及清单")
    require(len(programs) == 26 and raw["compile_counts"] == dict.fromkeys(programs, 1)
            and all(p["action"] == "compiled" and not p["unknown"] for p in programs.values())
            and sorted(p["sha256"] for k,p in programs.items() if k != "host")
            == sorted([*inputs["binaries"].values(), *inputs["mods"].values()]), "程序与实际执行")
    info = raw["environments"]["worker"]
    require(info["identity"]["execution"] == "native" and info["identity"]["arch"] == "x86_64", "架构")
    require(info["tools"]["msvc_target"]["value"] == "x64" and info["identity"]["runner"] == "windows-2025", "MSVC 目标")
    selection = {(k,n):status for k,n,status in test["selection"]}
    parsed = stored_value(parse(test["junit"].encode(), selection, True))
    require(all(test[k] == v for k,v in parsed.items()) and len(selection) == len(test["selection"]), "JUnit 原件")
    step_data = job_times(run, [job])
    row = document(raw, "worker", job["steps"])
    hosts = row["observations"]["host"]
    (a,b), = hosts["intervals_us"]
    named = {s["name"]: (timestamp(s["started_at"]), timestamp(s["completed_at"]))
             for s in job["steps"] if s["conclusion"] == "success"}
    service = service_times(job["steps"])
    early, finish = named["准备并编译"]
    require(early <= a/1e6 < b/1e6 <= finish, "独立 Host 编译区间")
    # 先扣除独立 Host，合并缓存、引导、Rust 步骤和进程内实测区间。
    service.setdefault("prepare", []).extend([ (early,a/1e6), (b/1e6,finish)])
    service["rust"] = [named["工作区测试"]]
    full = rust_intervals(raw["measurements"], raw["compiler_runs"], service)
    require(full["host"] == hosts and not any(left < b and right > a for left,right in full["rust"]["intervals_us"]),
            "重复计入 Host")
    return run, job, step_data, raw, test, row, full, dict(route=route, raw=artifact, summary=metrics)


def sample(item, sha):
    controller, run_id = item
    run, job, timing, raw, test, row, full, receipts = check_run(run_id, controller, sha)
    url = f"{URL}/jobs/{job['id']}/logs"
    try:
        data = api(url, binary=True)
    except subprocess.CalledProcessError as exc:
        if b"--allow-escape-sequences" not in exc.stderr:
            raise
        data = subprocess.check_output(["gh", "api", url, "--allow-escape-sequences"])
    env = test["inputs"]["environment"]
    image = [env["ImageOS"],env["ImageVersion"]]
    require(all(image) and all(env[k] == raw["environments"]["worker"]["audit"][k]
                               for k in ("ImageOS","ImageVersion")), "构建镜像")
    clocks = {}
    require(raw["restore"]["deps"]["status"] == "exact" and raw["restore"]["sccache"]["status"] == "prefix", "热缓存")
    for name in ("sccache", "deps"):
        key = raw["restore"][name]["key"]
        require(data.count(f"Cache restored from key: {key}".encode()) == 1, "还原键")
    issues = row["gaps"] + timing["jobs"][0]["gaps"] + [g for s in timing["steps"] for g in s["gaps"]]
    for key in ("setup","compile","test","report"):
        m = raw["measurements"][key]
        if not (m["logical_cpu"] == m["cargo_build_jobs"] == m["bootstrap_jobs"] == 4):
            issues.append(key+"-jobs")
        if m["resources"]["samples"] < 2 or m["resources"]["cpu_seconds"] is None:
            issues.append(key+"-cpu")
        usage = m["resources"]
        clock = clocks[key] = usage["job_clock"]
        ticks = clock["end_ticks"] - clock["start_ticks"]
        if (clock["seconds"] <= 0 or ticks < 0 or clock["children"] < 0 or not usage["peak"]["tree_rss_bytes"]
                or usage["peak"].get("cpu_cores", -1) < 0
                or usage["cpu_seconds"] != stored_value(ticks / 10_000_000)
                or (key in ("compile","test") and not (ticks > 0 and clock["children"] > 0))):
            issues.append(key+"-clock")
    if test["peaks"].get("windows-home") != 1:
        issues.append("windows-home-overlap")
    slots = test["trace"]["jobs"]
    if slots["unknown"] or slots["observed"] != [4] or slots["slots"] != [4] or not 0 < slots["peak"] <= 4:
        issues.append("author-slots")
    inputs = execution_inputs(test["inputs"], "rust")
    require(digest(inputs) == test["effective"], "执行指纹")
    files = inputs.pop("binaries")
    require(len(files) == 24 and len(inputs["mods"]) == 1, "测试程序和辅助程序范围")
    files = files | inputs["mods"] | {"host": raw["programs"]["host"]["sha256"]}
    require(len(files) == 26 and all("upload_error" not in p for p in raw["programs"].values()), "程序暂存")
    transfers = raw["transfers"]
    require(transfers["recovered_bytes"] == 0 and transfers["stage_and_verify_us"] > 0 and
            transfers["staged_bytes"] == sum(p["size"] for p in raw["programs"].values()), "程序字节数")
    measures = {k: raw["measurements"][k]["duration_us"] for k in ("setup","compile","test")}
    times = {s["number"]: timestamp(s["completed_at"])-timestamp(s["started_at"])
             for s in job["steps"] if s["number"] in (6,7,8,19,20) and s["conclusion"] == "success"}
    require(len(times) == 5, "服务端步骤")
    selected = {
        "loader::security::verified_bytes_survive_replacement_and_source_is_unlocked",
        "state::tests::state_live_process_lease_is_released_by_sigkill",
        "store::profile::tests::nonempty_unmarked_home_and_concurrent_writer_are_rejected",
        "trust::windows::tests::bundle_snapshot_keeps_jsonl_suffix_and_cleans_up",
        "ci::author_jobs::tests::two_projects_share_four_slots_and_unrelated_work_does_not_queue",
        "ci::build::tests::independent_smoke_cases_and_failures",
        "three_versions_during_replies_do_not_lock_installation",
    }
    cases = {name:ms for _, name, _, ms in test["cases_ms"] if name in selected}
    require(selected == cases.keys(), "互斥与清理相关用例")
    require(all(state == "selected" for _,name,state in test["selection"] if name in selected), "相关用例实际执行")
    expected = {"new_test_pack_update_and_rejections", "template_without_nextest"}
    author_cases = {n:[t,ms] for k,n,t,ms in test["cases_ms"] if k == "cargo-cm::author" and n in expected}
    require(author_cases.keys() == expected and all(ms > 0 for t,ms in author_cases.values()), "作者用例")
    overlap = max(0, min(t+ms for t,ms in author_cases.values()) - max(t for t,ms in author_cases.values()))
    author = test["author_dependencies"]
    require(author["status"] == ("prepared" if sha == CANDIDATE else "not-piloted"), "作者依赖模式")
    if author["status"] == "prepared":
        require(author["units"] > 0 and author["bytes"] > 0 and author["copied_bytes"] == 2 * author["bytes"]
                and all(author[k] > 0 for k in ("generated_seconds", "compile_seconds", "copy_verify_seconds", "verify_seconds")), "作者依赖复制及核对")
    commands = {}
    for kind in ("cargo", "nextest"):
        commands[kind] = [(c["action"], c["success"]) for c in test["trace"]["commands"][kind]]
        require([ok for action,ok in commands[kind] if action == "test"] == [True,False]
                and ("new",True) in commands[kind] and ("pack",True) in commands[kind], "作者命令")
    if overlap <= 0:
        issues.append("author-overlap")
    prep = sum(author.get(k, 0) for k in ("generated_seconds","compile_seconds","copy_verify_seconds","verify_seconds"))
    author_cost = prep + (sum(ms for t,ms in author_cases.values()) - overlap) / 1000
    require(author_cost <= measures["test"]/1e6 + 0.005, "作者耗时与测试区间")
    worker = timing["jobs"][0]
    trigger = timestamp(controller["created_at"])
    end = worker["end"]
    waits = [(worker["ready"], worker["start"])]
    ready = trigger
    cost = worker["runner"]
    for ident, start, finish in controller["jobs"]:
        start, finish = timestamp(start), timestamp(finish)
        require(ready <= start <= finish <= end, "主仓时间线")
        cost += finish - start
        waits.append((ready, start))
        ready = finish
    require(trigger <= worker["ready"] <= ready, "派发时间")
    details = dict(controller=controller, worker=worker, artifact=receipts, phase=row["service"],
                   host=full["host"], rust=full["rust"], resources=row["resources"],
                   fixture=test["trace"]["fixture"], slots=slots, junit=test["sha256"], uuid=test["uuid"],
                   requests=row["compilation"]["workspace"], compiles=raw["compile_counts"],
                   selection=test["counts"], execution=test["effective"], host_sha=files["host"],
                   kernel=raw["environments"]["worker"]["audit"]["release"],
                   author_cases=author_cases, author_overlap_ms=overlap, author_cost_s=author_cost,
                   author=author, author_calls=commands, preparation_s=prep,
                   clocks=clocks, cases_ms=cases, peaks=test["peaks"], files=files, transfers=transfers, measures_us=measures, steps_s=times,
                   restore=raw["restore"], caches=row["caches"])
    return dict(entry="worker", platform="windows-x64", pipeline="standard", scenario="warm", mode="rebuild",
                experiment="CM_CI_AUTHOR_DEPS=pilot", source=BASE, revision=sha, baseline=MAIN,
                assertions=digest([inputs,commands]), selection=inputs["selection"], case_inventory=digest(test["selection"]),
                resources=["windows-2025",4,*image], toolchain=digest(raw["environments"]["worker"]["tools"]),
                artifacts=digest(files), cache=digest(raw["restore"]), result=digest(test["counts"]),
                executed=row["executed"], status=run["conclusion"], issues=issues, origin=f"{REPO}/{run_id}/1/{job['id']}",
                rust=full["rust"]["seconds"], rust_us=full["rust"]["duration_us"], runner=cost, wall=end-trigger,
                queue=intervals(waits)["seconds"], evidence=details)


pairs = [[sample(a, BASE), sample(b, CANDIDATE)] for a,b in PAIRS]
for side in zip(*pairs):
    if len({s["artifacts"] for s in side}) != 1:
        for s in side:
            s["issues"].append("unstable-programs")
for left, right in pairs:
    if left["evidence"]["files"] != right["evidence"]["files"]:
        left["issues"].append("different-programs")
result = paired(pairs)
print(result["summary"])
with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
    emit([result], f)
    print("\n| 基线作业 | 候选作业 | Rust 秒 | 夹具归档秒 | 加载秒 | 降幅或排除原因 |\n|---|---|---|---|---|---|", file=f)
    for pair in result["pairs"]:
        left, right = pair["baseline"], pair["candidate"]
        sides = left, right
        jobs = [s["evidence"]["worker"]["id"] for s in sides]
        times = " → ".join(f"{s['rust']:.3f}" for s in sides)
        archive, load = [" → ".join(f"{s['evidence']['fixture'][key]['seconds']:.3f}" for s in sides)
                         for key in ("archive","load")]
        status = ", ".join(pair["excluded"]) or f"{pair['reduction']:.3f}%"
        print(f"| {jobs[0]} | {jobs[1]} | {times} | {archive} | {load} | {status} |", file=f)
Path("worker-pairs.json").write_text(json.dumps(result, ensure_ascii=False, allow_nan=False), encoding="utf-8")
