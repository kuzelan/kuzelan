/* M2.6 loader input, hand-written against capdl-loader-app's C ABI.
 * The loader updates the mapping records in place. Its own root caps survive. */
#include "capdl_spec.h"

#if !defined(CONFIG_ARCH_AARCH64) || CDL_PT_NUM_LEVELS != 3 || defined(CONFIG_KERNEL_MCS)
#error "Expected AArch64 EL2 with 40-bit PA and classic scheduling"
#endif
#if CONFIG_CAPDL_LOADER_STATIC_ALLOC || defined(CONFIG_CAPDL_LOADER_WRITEABLE_PAGES)
#error "Require dynamic allocation and no debugger write access to executable pages"
#endif

#ifdef CONFIG_DEBUG_BUILD
#define NAME(s) .name = s,
#else
#define NAME(s)
#endif
#define SLOTS(a) { .num = sizeof(a) / sizeof((a)[0]), .slot = (a) }

/* Allocate largest first to limit untyped fragmentation. */
enum { Root, Directory, Table, Code, Stack, Buffer, Task, CSpace, Park, ObjectCount };
enum { Radix = 2, Entry = 0x400000, StackTop = 0x402000 };
_Static_assert(seL4_PageBits == 12 && seL4_PageTableIndexBits == 9, "unexpected page layout");
_Static_assert(ObjectCount <= CONFIG_CAPDL_LOADER_MAX_OBJECTS, "loader object limit");

static CDL_CapSlot root[] = {
    { .slot = 0, .cap = { .type = CDL_PDCap, .obj_id = Directory, .vm_attribs = CDL_VM_CacheEnabled } },
};
static CDL_CapSlot directory[] = {
    { .slot = 2, .cap = { .type = CDL_PTCap, .obj_id = Table, .vm_attribs = CDL_VM_CacheEnabled } },
};
/* In this loader a frame mapping's Grant bit selects execute permission.
 * Omitting it requests ExecuteNever for both writable pages. */
static CDL_CapSlot table[] = {
    { .slot = 0, .cap = { .type = CDL_FrameCap, .obj_id = Code,
        .vm_attribs = CDL_VM_CacheEnabled, .rights = CDL_CanRead | CDL_CanGrant } },
    { .slot = 1, .cap = { .type = CDL_FrameCap, .obj_id = Stack,
        .vm_attribs = CDL_VM_CacheEnabled, .rights = CDL_CanRead | CDL_CanWrite } },
    { .slot = 2, .cap = { .type = CDL_FrameCap, .obj_id = Buffer,
        .vm_attribs = CDL_VM_CacheEnabled, .rights = CDL_CanRead | CDL_CanWrite } },
};

/* These references configure the TCB. Only the CNode slots below are
 * addressable by the child. Slot zero stays empty, including for faults. */
static CDL_CapSlot task[] = {
    { .slot = CDL_TCB_CTable_Slot, .cap = { .type = CDL_CNodeCap, .obj_id = CSpace,
        .data = CDL_CapData_MakeGuard(seL4_WordBits - Radix, 0) } },
    { .slot = CDL_TCB_VTable_Slot, .cap = { .type = CDL_PUDCap, .obj_id = Root } },
    { .slot = CDL_TCB_IPCBuffer_Slot, .cap = { .type = CDL_FrameCap, .obj_id = Buffer,
        .rights = CDL_CanRead | CDL_CanWrite } },
};
static CDL_CapSlot cspace[] = {
    { .slot = 1, .cap = { .type = CDL_NotificationCap, .obj_id = Park, .rights = CDL_CanRead } },
};

static CDL_Object objects[ObjectCount] = {
    [Root] = { NAME("root") .type = CDL_PUD, .slots = SLOTS(root) },
    [Directory] = { NAME("directory") .type = CDL_PD, .slots = SLOTS(directory) },
    [Table] = { NAME("table") .type = CDL_PT, .slots = SLOTS(table) },
    [Code] = { NAME("code") .type = CDL_Frame, .size_bits = seL4_PageBits,
        .frame_extra.fill[0] = {
            .type = CDL_FrameFill_FileData, .dest_len = 4096,
            .file_data_type = { .filename = "task.bin" },
        } },
    [Stack] = { NAME("stack") .type = CDL_Frame, .size_bits = seL4_PageBits },
    [Buffer] = { NAME("buffer") .type = CDL_Frame, .size_bits = seL4_PageBits },
    [Task] = { NAME("kuzelan") .type = CDL_TCB, .slots = SLOTS(task),
        .tcb_extra = {
            .pc = Entry, .sp = StackTop, .ipcbuffer_addr = StackTop,
            .priority = 1, .max_priority = 1, .resume = true,
        } },
    [CSpace] = { NAME("cspace") .type = CDL_CNode, .size_bits = Radix, .slots = SLOTS(cspace) },
    [Park] = { NAME("park") .type = CDL_Notification },
};

CDL_Model capdl_spec = {
    .num = ObjectCount, .objects = objects, .domainSetStart = (seL4_Word)-1,
};
