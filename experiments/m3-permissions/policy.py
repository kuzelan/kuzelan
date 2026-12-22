"""Independent logical-to-M2 binding for the frozen v1 contract."""

from probe import PAGE, require
from reconcile import aliases, check_runtime, check_setup, embedded_view, installed_view, originals

# Logical regions in the M2 ELFs and the two runtime stacks. A second
# mapping of a frame is never authorised by its virtual address alone.
IPC = 0xfffffff000
ENTRY = 0x200000
DEBUG_EXCESS = ["DebugHalt", "DebugDumpScheduler", "DebugSnapshot", "DebugCapIdentify",
                "DebugNameThread"]


def expected(contract):
    """Bind the logical graph without looking at the archive or kernel memory."""
    require(contract["unlisted"] == "deny" and contract["incomplete"] == "unknown", "policy defaults")
    edges = {(e["holder"], e["object"]): e for e in contract["edges"]}
    require(len(edges) == len(contract["edges"]), "duplicate edge")

    slots_by_object = {obj: e["slot"] for (_, obj), e in edges.items() if "slot" in e}

    def rights(holder, obj, kind):
        edge = edges.pop((holder, obj))
        require(edge["kind"] == kind and edge["changed_by"] in contract["changes"], obj)
        return edge["rights"]

    nodes, threads, mappings = {}, {}, {}
    for role, suffix, text, data, stack in (("task", "kuzelan_boot", 1, 1, 2),
                                            ("monitor", "monitor", 3, 3, 1)):
        node = "cnode_" + suffix
        root = node + "_root" if role == "task" else node
        space = "pud_" + suffix
        buffer = "frame_ipcbuf_" + suffix
        reply = "reply_" + suffix
        bound = [role + "." + k for k in ("cspace", "vspace", "ipc_buffer", "scheduling_context")]
        slots = nodes[node] = {}
        caps = threads[role] = {
            "0": dict(target=root, guard=0, guard_bits=0 if role == "task" else 55),
            "1": dict(target=space),
            "4": dict(target=buffer, cached=True, rights=["read", "write"]),
            "6": dict(target="sched_context_" + suffix),
        }
        require(rights(role, role + ".reply", "cap") == ["reply"], "reply policy")
        # The reply object permits reply. Its optional Grant bit must be clear.
        if role == "task":
            nodes[root] = {"0": dict(target=node, guard=0, guard_bits=49)}
            nt = edges[role, "task.notification"]
            slots[str(nt["slot"])] = dict(target="ntfn_kuzelan_boot", badge=nt["badge"],
                                          rights=rights(role, "task.notification", "cap"))
            require(rights(role, "task.vspace", "cap") == ["reference"], "VSpace policy")
            slots[str(slots_by_object["task.vspace"])] = dict(target=space)
            slots[str(slots_by_object["task.reply"])] = dict(target=reply, rights=[])
            bound.append("monitor.fault")
            caps["5"] = dict(target="ep_fault_monitor", badge=1, rights=["send", "grant_reply"])
        else:
            slots["1"] = dict(target="ep_fault_monitor", badge=0,
                              rights=rights(role, "monitor.fault", "cap"))
            slots["2"] = dict(target=reply, rights=[])
            require(rights(role, "task.tcb", "cap") == ["thread_control"], "thread policy")
            slots["10"] = dict(target="tcb_kuzelan_boot")
        require(rights("kernel", role + ".tcb", "binding") == bound, "kernel bindings")
        require(rights(role, "debug.console", "ambient") == ["print"], "debug policy")
        pages = mappings[role] = {}
        if role == "task":
            require(edges[role, "task.text"]["entry"] == ENTRY, "task entry")
        for region, first, count in (("text", ENTRY, text), ("data", ENTRY + PAGE * text, data),
                                     ("stack", IPC - PAGE * (stack + 1), stack), ("ipc_buffer", IPC, 1)):
            access = rights(role, role + "." + region, "mapping")
            for i in range(count):
                va = first + PAGE * i
                if region == "stack":
                    target = "frame_monitor_stack" if role == "monitor" else f"frame_{suffix}_stack_{i:09}"
                elif region == "ipc_buffer":
                    target = buffer
                else:
                    target = f"frame_elf_{suffix}_{(va - ENTRY) // PAGE:09}"
                pages[str(va)] = dict(target=target, cached=True, rights=access)
    require(rights("initialiser", "boot.resources", "residual") == ["inert_only"], "setup policy")
    require(rights("kernel", "guest.ram", "privileged") == ["read", "write", "manage_objects"]
            and rights("observer", "guest.state", "privileged") ==
            ["read", "write", "stop", "resume", "replace"], "trust boundary")
    require(not edges, "unaccounted policy edge")
    return dict(cnodes=nodes, threads=threads, mappings=mappings)


def differences(left, right, path=""):
    if isinstance(left, dict) and isinstance(right, dict):
        result = []
        for key in sorted(left.keys() | right.keys()):
            result.extend(differences(left.get(key), right.get(key), f"{path}/{key}"))
        return result
    return [] if left == right else [dict(path=path, expected=left, actual=right)]


def kernel_profile(header):
    config = {line.split()[1]: line.split()[2] for line in header.splitlines()
              if line.startswith("#define CONFIG_") and len(line.split()) == 3}
    for field in ("KERNEL_MCS", "ARM_HYPERVISOR_SUPPORT", "ARM_PA_SIZE_BITS_40",
                  "HARDWARE_DEBUG_API", "PRINTING", "MAX_NUM_NODES", "NO_BENCHMARKS"):
        require(config.get("CONFIG_" + field) == "1", f"unsupported profile: {field}")
    require(config.get("CONFIG_TIMER_FREQUENCY") == "62500000"
            and "CONFIG_DANGEROUS_CODE_INJECTION" not in config
            and "CONFIG_ENABLE_SMP_SUPPORT" not in config, "unexpected kernel configuration")
    require(config.get("CONFIG_DEBUG_BUILD") == "1", "debug layout required")
    return DEBUG_EXCESS.copy()


# Pinned decodeARMVSpaceRootInvocation dispatches these on a mapped VSpace.
# v1 lists only "reference". Keep inferred operations separate from raw slots.
VSPACE_OPS = ["ARMVSpaceClean_Data", "ARMVSpaceInvalidate_Data",
              "ARMVSpaceCleanInvalidate_Data", "ARMVSpaceUnify_Instruction"]


def vspace_operations(view):
    root = view["threads"]["task"]["1"]["target"]
    return {f"task/{slot}": VSPACE_OPS.copy()
            for slot, cap in view["cnodes"]["cnode_kuzelan_boot"].items()
            if cap["target"] == root}


def reconcile(contract, spec, live, header):
    policy = expected(contract)
    embedded = embedded_view(spec)
    addresses = originals(spec, live)
    check_setup(live)
    check_runtime(live, addresses)
    installed = installed_view(spec, live, addresses)
    shared = aliases(live)
    writable_code = [va for va, p in live["spaces"]["initialiser"]["pages"].items()
                     if "write" in p["rights"] and "execute" in p["rights"]]
    # The pinned kernel's debug dispatcher and the host are outside the capDL graph.
    ambient = kernel_profile(header)
    inferred = dict(embedded=vspace_operations(embedded), installed=vspace_operations(installed))
    result = dict(policy_to_embedded=differences(policy, embedded),
                  embedded_to_installed=differences(embedded, installed),
                  policy_to_installed=differences(policy, installed),
                  physical_objects=addresses, aliases=shared,
                  setup_writable_executable=writable_code, ambient=ambient, unlisted_operations=inferred)
    # A snapshot can falsify the contract but cannot guarantee future inertness.
    result["verdict"] = "REJECT" if (shared or writable_code or ambient or inferred["installed"] or
                                     result["policy_to_installed"]) else "UNKNOWN"
    return result


def check_regression(result, spec):
    """Require this exact negative result, never accept a different failure."""
    require(result["verdict"] == "REJECT" and result["ambient"] == DEBUG_EXCESS, "debug drift")
    binding = [dict(path="/threads/task/8", expected=None, actual=dict(target="ntfn_kuzelan_boot"))]
    require(not result["embedded_to_installed"], f"installation drift: {result['embedded_to_installed']}")
    for key in ("policy_to_embedded", "policy_to_installed"):
        require(result[key] == binding, f"{key} drift: {result[key]}")
    for view in ("embedded", "installed"):
        require(result["unlisted_operations"][view] == {"task/3": VSPACE_OPS},
                f"{view} VSpace operations drift")
    expected_aliases = {}
    for role, pages in spec["mappings"].items():
        for va, cap in pages.items():
            frame = spec["objects"][cap["target"]]
            if "index" in frame:
                expected_aliases[frame["pa"]] = [
                    dict(role=role, va=int(va), rights=cap["rights"]),
                    dict(role="initialiser", va=spec["frame_va"] + frame["index"] * PAGE,
                         rights=["read", "write", "execute"])]
    require(len(expected_aliases) == 8 and result["aliases"] == expected_aliases, "alias drift")
    require(len(result["setup_writable_executable"]) == 91, "setup access drift")
