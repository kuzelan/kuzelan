"""Only for the four-case build’s pinned restricted ELF. No kernel instructions are edited."""

BOOT = 0x60232000
SMC = False
END = 78
BASE = 0x60280000
BITS = 19
# Physical locations of the ELF symbols, except the two virtual idle pointers.
CURRENT = 0x60027148
IDLE = 0x600271d0
IDLE_PTR = 0xffc0023c00
CURRENT_SC = 0x60027298
IDLE_SC = 0xffc0027200
ASIDS = 0x60026528
HW_ASIDS = 0x60026948
IRQ_NODE = 0x60028000
QUEUES = ((0x60026940, 1), (0x600272b0, 2), (0x60026000, 5), (0x6002a000, 512))
DISPATCH_PA = 0x6001c050
ERROR_TYPE = 0x60027198
FAULT = 0x600271a0
IDLE_PC = 0xffc00111a4
ESR_INDEX = 2
FAULT_VCPU = 0xffc001c324
UNKNOWN_CALL = 0xffc001f43c
FAULT_UNKNOWN = 0xffc001c0b4
FAULT_VM = 0xffc001c294
SIGNAL_RETURN = 0xffc001ed64
KERNEL = {
    "syndrome": (0xffc001085c, 0xd53cd053),  # X25 ESR at 082c, FaultIP saved at 0858, X0 <- X25 at 0864
    "vcpu": (0xffc001c2b0, 0xa9be7bfd),  # handleVCPUFault, X0 ESR
    "decode": (0xffc001ec94, 0xa9be7bfd),  # decodeInvocation, X20 user, X0..7 unchanged
    "rights": (0xffc001ed30, 0xb6c80cc4),  # tbz X4,#57,invalid, X3..5 intact
    "invalid": (0xffc001eec8, 0xb0000040),  # X3..5 intact, stores error type 2 and returns 3
    "signal": (0xffc001b040, 0xa9bd7bfd),  # sendSignal, X0 ntfn X1 badge, larger frame
    "result": (0xffc001effc, 0xf100101f),  # cmp X0,#4 after decodeInvocation
    "abort": (0xffc0011cd4, 0xb4000301),  # handleVMFault, X0 user X1 instruction X23 SPSR X25 ESR
    "instruction": (0xffc0011ce8, 0xd00000a1),  # X2 ESR X3 saved FaultIP
    "data": (0xffc0011d3c, 0xd00000a1),  # X2 ESR X3 FAR
    "unknown": (0xffc001c050, 0xa9be7bfd),  # handleUnknownSyscall, X0 syscall
    "fault": (0xffc001bc00, 0x9275d001),  # handleFault, X0 user
}
IMAGE = "34e2a17dadcf51b6d5c4c67fb1f65c6e422b81b659d4894b371287327ac9fd31"
PREFIX = "b4c8d493f3ec0bab08d054ebcddaaeb17b7ee940af080488a1fef678f05704d6"
EXTRA_IMAGE = "0e50b92253ddc7e9bdab39d3bff3fafb392794a79efaf8375c8dcb6b8b0e18ef"
DISPATCH = "bca3cc8bcc6119224c168a8a44d5f49b13b1662c42ae7683f7e220f6f529b18e"
PAYLOAD = "0729c269a0619be34bb1a1ed8034c1b14ccdad82705c2e7666e4cb4e2d098bb0"
IMAGES = {
    "private": "61ef7e2a351460c4b7428915a8b0a1ccfa17795628964fd827733533066c710f",
    "write": "09e9c38c1a717c0f625b7537b47c3bb3e91d01c5c9f69766c033bc6274c3a351",
    "execute": "21a52db7a2ffeca3c964220d3d9e6e422b18159f1e7aca264ae7707fefc578dc",
    "unmapped": "ee5d8f130746725d13e473ba14dada76c9d344fb5c23a5e3dc3ba045988cd1b9",
    "empty": "c35f71e53330397e21b24f6ddf765863a4fd9222d24e5aa3a68ee3d9699a4b99",
    "signal": "0ceb20b561b3a32add19ac329f63ff5911e1726f82ea41d6e9eed1c54d963ed3",
    "extra": "5b5712c44436e6f3816dd202268cfbf78eb1f54433159db2f6ea93ec98faa305",
    "restored": "0ceb20b561b3a32add19ac329f63ff5911e1726f82ea41d6e9eed1c54d963ed3",
    "halt": "7c39f2bb01db3f7515ea990a643e517120608ca337da58efe32c9dbbdebe6948",
    "dc_cvau": "7e05ee0322098d430836ec64936a0ea96ab3856beb9473795f9a806a4389ae2e",
    "dc_civac": "e40134f8efe841a8bbc78d43055695701e0b761b32faf7ca0484e1deb12339ce",
    "dc_cvac": "324747465326ff453d6e6db2afbf38dfd02651dfd6662638779611229cb902b6",
    "ic_ivau": "d4a1dbfb694f1b2f89dbbc5ee41006be81c35b02a66d4cf2ce8f95ddb5f3efbd",
    "ctr": "1eff730b6214211a7ce83a5adbb8c09e93f95e78d3ba68d6a97e58764b1c02d7",
    "cntpct": "c8a4214d00aab137a7794b4520dc818f391d434c916e03bf9ddb3c1e218f26e6",
    "cntfrq": "bafe9da94ab409e74aff8a305a9d6a1c4e07b237c980265ba590d617774550ac",
    "cntp_ctl": "71a7f4f3ffd3065b34a1c38e4f2b0489a4b5cd8a7f86bd1aa8e145e1041fac86",
    "cntp_cval": "afd919326a3c37cd564dfa41bfd060db83fce8743bb706f29f26f8e85dcfd2b7",
    "cntp_tval": "1dbafc6228240ba05f8e1bdfbb2f5e3930d6f1b761eef5c1e634975d2d3c669b",
    "write_ctl": "b1532b4cb170b879f9cfccb73bb8a2400831c92d846162472746abba1c1daf33",
    "write_cval": "f0b16c855488f7a6d763891fd01cd66abfaa179f3d293afc4ff2a0edce19a7b3",
    "write_tval": "225af566d0ec05c3273a0b97065a668b8c081c9ce8d5601d5b63697848dec3a2",
}
