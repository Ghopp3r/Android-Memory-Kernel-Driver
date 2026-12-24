# 优化版说明（相对上游 3795790）

> 本文只讲**相对上游 `Ghopp3r/Android-Memory-Kernel-Driver@3795790` 的增量改动**，
> 不重复上游 README 已描述的功能。
> 基线 commit：`3795790`（docs: refresh benchmarks ...）
> 优化 commit：`9f3da6e` → `999bcd7` → `d300ed6`（3 个提交，21 文件，+1316 / −183）

---

## 一、一句话总览

修了 **8 个真实 bug**（其中 3 个必然导致内核 panic 或堆溢出），
接通了 **2 个「写了但从没被调用」的子系统**，
新增了 **1 条完整卸载路径**（此前模块加载后永远卸不掉），
并把 CI 从「2 个 job」扩到「4 个 job / 7 KMI 矩阵」。

---

## 二、8 个 bug 修复（按严重度排序）

### BUG-1 `hook_engine.c` 跳板页从未被写入 —— 必然 panic

**根因**：`hook_prepare()` 把重定位后的原指令填进 `hook->relo_insts[]`（这是**内存里的数组**），
然后 `hook_install()` 只做了 `hook_engine_patch_window(origin_addr, tramp_insts, ...)`，
**从头到尾没有把 `relo_insts[]` 写进 `hook->relo_addr` 那块内存**。

后果：`relo_addr` 指向的是 vmalloc 出来的零页。任何经由 `orig_*` 的调用都会跳进全零内存。

**修复**（`driver/src/hook_engine.c` +39 行）：
新增 `hook_engine_write_relo()`，在 `hook_install()` 开头执行：

```c
static void hook_engine_write_relo(hook_t *hook)
{
	u32 bytes = (u32)hook->relo_insts_num * 4u;
	hook_engine_resolve_symbols();

	memcpy((void *)(uintptr_t)hook->relo_addr, hook->relo_insts, bytes);

	if (drv_caches_clean_inval_pou_ptr)
		drv_call_caches_clean_inval_pou(drv_caches_clean_inval_pou_ptr,
						hook->relo_addr,
						hook->relo_addr + bytes);
	else {
		asm volatile("dsb ish" ::: "memory");
		asm volatile("ic ialluis" ::: "memory");
		asm volatile("dsb ish" ::: "memory");
		asm volatile("isb" ::: "memory");
	}
}
```

同时 `hook_engine_patch_window()` 里 `(void)write_ro_memory(...)` 改成检查短写并打日志：

```c
{
	u64 end = dst + (u64)cnt * 4u;
	u64 wrote = write_ro_memory(dst, insns, (u64)cnt * 4u);

	if (wrote != end)
		LOGE("hook_engine_patch_window: write_ro_memory stopped at %llx (want %llx)\n",
		     (unsigned long long)wrote, (unsigned long long)end);
}
```

---

### BUG-2 `vfs_hijack.c` 换了 `f_op` 从不还原 —— rmmod 后 use-after-free

**根因**：`install_fops_proxy()` 把 fd 的 `file->f_op` 指向**模块内的静态单例**
`fops_proxy`，但 `stop_vfs_read_hook()` / `do_stop_vfs_read_hook()` 没有一处把它换回去。
模块卸载后，任何仍持有该 evdev fd 的进程调 `read()` → 跳进已卸载的模块代码。

**修复**（`driver/src/vfs_hijack.c` +20 行）：

```c
/* 换的时候记住 */
static struct file *hijacked_file;
static const struct file_operations *saved_fops;

/* install_fops_proxy() 内： */
	hijacked_file = file;
	saved_fops = real_fops;

/* 拆的时候还原（幂等） */
static void restore_fops_proxy(void)
{
	if (hijacked_file && saved_fops)
		WRITE_ONCE(hijacked_file->f_op, saved_fops);
	hijacked_file = NULL;
	saved_fops = NULL;
}
```

`do_stop_vfs_read_hook()` 和 `stop_vfs_read_hook()` 各调用一次 `restore_fops_proxy()`。

---

### BUG-3 `trace_hook.c` 的 `hook_t` 字段语义用错 —— 必然 HOOK_BAD_ADDRESS

**根因**：原 `install_one()` 写的是

```c
hk->func_addr    = addr;
hk->replace_addr = (u64)repl;
hk->origin_addr  = (u64)orig;   /* ← 这是「输出变量的地址」，不是内核函数地址 */
```

而 `hook_prepare()` 是按 `origin_addr` 去**读取被替换函数的指令**的。
此外 `hk->relo_addr` 从未赋值 —— `hook_prepare()` 的
`if (is_bad_address(hook->relo_addr)) return -HOOK_BAD_ADDRESS;` 必然失败。

**修复**：按 `hook_t` 的真实语义重写 `install_one()`：

| 字段 | 正确含义 |
|---|---|
| `func_addr` | 目标函数地址 |
| `origin_addr` | 目标函数地址（被替换的那个）|
| `replace_addr` | 我们写的替换函数 |
| `relo_addr` | vmalloc 出来的跳板缓冲区 |
| `origin_insts[]` | **[out]** 被覆盖的原指令 |
| `relo_insts[]` | **[out]** 重定位后的原指令 |

```c
	hk->func_addr    = addr;
	hk->origin_addr  = addr;
	hk->replace_addr = (u64)repl;
	hk->relo_addr    = relo;          /* vmalloc(TRACE_TRAMP_BYTES) */

	e = hook_prepare(hk);
	if (e != HOOK_NO_ERR) { vfree((void *)relo); return -EINVAL; }
	hook_install(hk);
	*orig = (void *)relo;             /* 跳板地址即「原函数」入口 */
```

---

### BUG-4 `trace_hook.c` 用 `kzalloc` 分配 1.1 MB —— 分配必然失败

`sizeof(struct hit_rec) = 4 + 16 + 256 = 276`，`TRACE_MAX_HITS = 4096`
→ `4096 × 276 = 1,130,496 B ≈ 1.08 MB`。

内核的 `kzalloc` 走 `kmalloc`，1 MB 连续物理内存（order 8）在 Android 上几乎必然失败。
**改为 `kvzalloc` / `kvfree`**（自动回退 vmalloc），并补上 `#include <linux/mm.h>`
（5.15 的 `kvzalloc`/`kvfree` 声明在 `include/linux/mm.h`）。

---

### BUG-5 `trace_hook.c` 跳板缓冲区 128 B < `relo_insts` 164 B —— 写越界

`RELOCATE_INST_NUM = 41`，`relo_insts[]` 最多 41 × 4 = **164 字节**。
原来 `#define TRACE_TRAMP_BYTES 128`，`hook_engine_write_relo()` 的 `memcpy` 会覆盖
到缓冲区之外（vmalloc 页，可能踩坏相邻页）。

**改为 256**，并写明约束：

```c
/* 缓冲区必须 >= RELOCATE_INST_NUM*4，否则 hook_engine_write_relo() 会把 relo_insts[] 写爆。 */
#define TRACE_TRAMP_BYTES 256
```

---

### BUG-6 `memory.c` `multi_read_process_memory` 吞掉错误 —— 失败也报成功

原代码：

```c
			if (vaddr_to_phys(target_mm, src_va, &phys) != 0)
				goto next;
			...
			(void)copy_to_user(...);           /* ← 返回值丢弃 */
next:
			remain -= chunk;
			...
	}
	...
	return 1;                                      /* ← 永远成功 */
```

**修复**：任何一页翻译失败或 `copy_to_user` 失败 → 立刻 `mmap_read_unlock` + `kvfree` + `return -EFAULT`。
（`comm.c` 里 `§Map inner rc (1/-errno) to writeback convention` 会在 `req.size` 写回 0。）

```c
			if (copy_to_user(...) != 0)
				goto fault;
		continue;

fault:
		mmap_read_unlock(target_mm);
		kvfree(staging);
		return -EFAULT;
```

---

### BUG-7 `comm.c` `TOUCH_DOWN` 忽略 `copy_to_user` 返回值

```c
	t.pressure = 1;
	(void)copy_to_user(arg, &t, sizeof(t));   /* ← */
	return 0;
```

改为：

```c
	if (copy_to_user(arg, &t, sizeof(t)) != 0)
		return -EFAULT;
```

---

### BUG-8 没有卸载路径 —— 加载后永远卸不掉（只能重启）

全仓 **`module_exit` 出现次数 = 0**。
且 `conceal_module()` 把 `mod->list` 从内核模块链表 `list_del` 掉，
`rmmod` 走 `find_module(name)` 查链表 → `No such file or directory`。

实测（13U / 5.15.188）：
```
$ rmmod my-driver
rmmod: failed to unload my-driver: No such file or directory
```

**修复（三层）**：

1. **新 ioctl `DRV_CMD_SHUTDOWN = 0x57`**（`driver/include/driver/uapi.h`）
   → `drv_teardown()`：反注册所有 kprobe、还原所有 hook、并把模块重新挂回模块链表
   （`reveal_module()` 用 `kallsym_lookup("modules")` 拿链表头 —— `modules` 是
   `kernel/module.c` 里的 static 符号，不能 extern）
2. **各子系统新增 exit 函数**（原来一个都没有）：

   | 文件 | 新函数 | 做什么 |
   |---|---|---|
   | `dirent_hide.c` | `dirent_hide_exit()` | 反注册 `filldir64` kprobe，清空 PID/名字两张表 |
   | `hwbp.c` | `hwbp_exit()` | `hwbp_clear_all(NULL)` 释放所有 tracker（owner=NULL 不过滤）|
   | `user_hook.c` | `user_hook_exit()` | `do_clear_all()` 还原所有 PTE hook 页 |
   | `input_synth.c` | `input_synth_exit()` | 反注册 2 个 input kprobe + `stop_vfs_read_hook()` + `kvfree(drv.pool)` |
   | `trace_hook.c` | `trace_hook_exit()` | `hook_remove()` + `vfree` 跳板 |
   | `vfs_hijack.c` | `restore_fops_proxy()` | 还原 `f_op`（见 BUG-2）|
   | `lifecycle.c` | `reveal_module()` | 改名回 `KCFG_DRIVER_NAME` + `list_add` 回模块链表 |

3. **`module_exit(exit_driver)`**（`lifecycle.c`），调用 `drv_teardown()`。
   加了 `g_teardown_done` 幂等保护 —— `DRV_CMD_SHUTDOWN` 走一次、`rmmod` 再走一次，
   两次都安全。

---

## 三、接通的 2 个「写了没接」的子系统

### SYS-1 `trace_hook.c` 之前根本没编进模块

- `driver/Kbuild` 里**没有** `src/trace_hook.o` → 这个文件根本不参与编译
- 也没有任何地方调用它的入口函数

**修复**：
- `driver/Kbuild` 加上 `src/trace_hook.o`
- 新增 `driver/src/trace_hook.h` 声明 `trace_hook_init()` / `trace_hook_exit()`
- `lifecycle.c::init_driver()` 里调用 `if (trace_hook_init()) LOGN("trace_hook disabled\n");`

编译验证（DDK 容器）：
```
  CC [M]  /repo/driver/src/trace_hook.o
```

### SYS-2 `vfs_hijack.c` 从未被调用

`install_vfs_read_hook()` / `stop_vfs_read_hook()` 在全仓**没有任何调用点**。
后果：`read_proxy` 永远不会被装上，触摸注入的「读真实 evdev 事件」那半截没生效。

**修复**（`input_synth.c`）：
- `install_input_hooks()` 末尾调用 `install_vfs_read_hook()`
- `input_synth_exit()` 调用 `stop_vfs_read_hook()`
- 失败只告警不阻断（`LOGW`），不影响触摸注入本身

---

## 四、CI 工作流重写

`.github/workflows/build.yml`：2 job → **4 job**

| job | 原 | 新 |
|---|---|---|
| `userspace` | ✓（只编 2 个）| ✓ 加 `memory_scanner` + `hook_demo`（共 4 个）|
| `build` | ✓（7 KMI） | ✓ 加 `kmi` 输入过滤、DDK_RELEASE 环境变量 |
| `bundle` | ✗ | ✓ 把 7 个 `.ko` 合成一个下载包 |
| `package-check` | ✗ | ✓ 校验每个预期 KMI 都有产物，缺一个就失败 |

其它改动：
- `workflow_dispatch` 输入：`kmi` / `ddk_release` / `hide_self_module` / `hide_vmap` / `hide_task` / `hide_kgsl_strength` / `driver_name`
- 修掉 `env.DEFAULT_DDK_RELEASE` 用在 `container.image`（`env` 上下文在该处不可用）→ 改字面量
- 修掉门控断言 `A && B || C`（B 失败会落到 C）→ 改 `if/else`
- 6.12 的 KCFI 两道检查保留（`.config` + `*.cmd` 里的归一化编译选项）

---

## 五、新增用户态示例与工具

| 文件 | 行 | 说明 |
|---|---:|---|
| `client/examples/hook_demo.cpp` | 278 | 端到端示例：握手 → 找 PID → 内存读/写/multiRead → HWBP → PTE hook → 隐藏 → 触摸 → 清理。**默认只跑只读+可逆步骤**，破坏性步骤需 `--unsafe` |
| `client/src/memory_scanner.cpp` | 214 | 内存搜索 CLI（i32/i64/u32/f32/f64），支持搜到后改值 |
| `client/CMakeLists.txt` | — | 新增 `hook_demo` target |
| `driver/src/trace_hook.c/.h` | 233 | 文件访问追踪（`do_faccessat` / `filp_open` inline hook，按 comm 过滤）|

---

## 六、编译验证

```bash
# DDK 容器（5.15.188 树）
echo '175178' | sudo -S -p '' docker run --rm \
  -v "$REPO:/repo" -w /repo/driver \
  -e DRIVER_NAME=my-driver -e HIDE_SELF_MODULE=1 -e HIDE_VMAP=1 \
  -e HIDE_TASK=1 -e HIDE_KGSL_STRENGTH=0 \
  ghcr.io/ylarod/ddk:android13-5.15-20250825 \
  bash -c 'make -j$(nproc)'
```

结果：14 个 `.o` 全编 + `my-driver.o` + LTO + `my-driver.ko` + BTF，`RC=0`。
vermagic：`5.15.188-g97b631bf0f53-dirty SMP preempt mod_unload modversions aarch64`。

---

## 七、真机验证状态（**重要 —— 有已知问题**）

### 已确认可用的

- 旧版 ko 在 13U（ishtar / 2304FPN6DC / 5.15.188）可正常 `insmod`：
  ```
  [ 403128.641825] [memory-driver] driver_entry
  [ 403128.645501] [memory-driver] kallsym_init: kallsyms_lookup_name resolved at ...
  [ 403128.682151] [memory-driver] hwbp: hardware caps brps=6 wrps=4
  [ 403128.693235] [memory-driver] module_hide: /proc/modules scrub armed @ ...
  [ 403128.786511] [memory-driver] conceal_vmap: unlinked va ...
  ```
- `rmmod my-driver` → `No such file or directory`（印证 BUG-8：旧版确实卸不掉）

### ⚠️ 未通过：新 ko 加载后设备重启

把新编的 ko 推到 `/data/local/tmp/my-driver-new.ko` 并 `insmod` 后，
**adb 立刻掉线，设备自动重启**（uptime 归零）。
`/sys/fs/pstore/` 为空、无 `/proc/last_kmsg`，**没取到 panic 现场**。

设备重启后 `/data/adb/service.d/mydriver.sh` 会自动 `insmod` 回旧版
`/data/adb/tools/my-driver.ko`（3040472 B），所以当前跑的还是旧版。

**推论**：新加入 `init_driver()` 的 `trace_hook_init()` 是头号嫌疑 ——
它会在模块 init 阶段执行 `hook_prepare()` + `hook_install()`（inline patch 内核函数），
而 `hook_engine_write_relo()` 是新代码，尚未在真机上验证过。

状态：**待定位**。下一步计划是先只保留「不碰 inline hook」的修复（BUG-2/6/7/8 + SYS-2），
确认稳定后再单独打开 `trace_hook` 定位。

---

## 八、改动文件全清单（21 个）

**新增 4 个**

```
driver/src/trace_hook.c      214 行
driver/src/trace_hook.h       19 行
client/examples/hook_demo.cpp 278 行
client/src/memory_scanner.cpp 214 行
```

**修改 17 个**

```
.github/workflows/build.yml
client/CMakeLists.txt
driver/Kbuild
driver/include/driver/uapi.h
driver/src/comm.c
driver/src/dirent_hide.c
driver/src/dirent_hide.h
driver/src/hook_engine.c
driver/src/hwbp.c
driver/src/hwbp.h
driver/src/input_synth.c
driver/src/input_synth.h
driver/src/lifecycle.c
driver/src/memory.c
driver/src/user_hook.c
driver/src/user_hook.h
driver/src/vfs_hijack.c
```

统计：**+1316 / −183 行**（`git diff --stat 3795790 d300ed6`）
