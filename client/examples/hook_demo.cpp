// SPDX-License-Identifier: GPL-2.0
//
// hook_demo.cpp — my-driver.ko 用户态完整对接示例
//
// 演示链路：
//   1. reboot() 魔数握手换 fd
//   2. 按包名找 PID
//   3. 读模块基址 / 读内存 / 写内存 / 批量读
//   4. 硬件断点安装 → 取命中 → 卸载
//   5. PTE hook 改返回值 → 卸载
//   6. 隐藏 PID / 文件名
//   7. 触摸注入
//   8. 清理
//
// 用法：
//   hook_demo <包名|pid> [模块名] [--unsafe]
//   例：hook_demo com.tencent.tmgp.sgamece libUE4.so
//
// 默认只跑「只读 + 可逆」的步骤：握手、找 PID、读内存、批量读、隐藏、触摸。
// --unsafe 才会执行破坏性步骤：硬件断点改寄存器、PTE hook 改目标函数返回值。
// 这两步会把目标进程改掉，非目标验证场景不要加 --unsafe。

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "Driver.h"

// ─────────────────────────────────────────────────────────────
// 辅助
// ─────────────────────────────────────────────────────────────

static bool isAllDigits(const std::string& s) {
    if (s.empty()) return false;
    for (char c : s)
        if (c < '0' || c > '9') return false;
    return true;
}

static void step(int n, const char* name) {
    std::printf("\n── [%d] %s ──\n", n, name);
}

static const char* ok(bool v) { return v ? "OK" : "FAIL"; }

// ─────────────────────────────────────────────────────────────
// 主流程
// ─────────────────────────────────────────────────────────────

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <package|pid> [module] [--unsafe]\n", argv[0]);
        return 1;
    }

    const std::string target = argv[1];
    std::string module = "libUE4.so";
    bool unsafe = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--unsafe") unsafe = true;
        else module = a;
    }

    // ── 1. 握手 ──────────────────────────────────────────────
    step(1, "reboot() 握换取 fd");
    if (!driver.open()) {
        std::fprintf(stderr, "driver.open failed: errno=%d (%s)\n", errno, std::strerror(errno));
        return 3;
    }
    std::printf("driver.open: OK\n");
    std::printf("hwbpAvailable: %d\n", driver.hwbpAvailable() ? 1 : 0);

    // ── 2. 找目标进程 ────────────────────────────────────────
    step(2, "解析目标 PID");
    pid_t pid = 0;
    if (isAllDigits(target)) {
        pid = static_cast<pid_t>(std::atoi(target.c_str()));
    } else {
        auto found = driver.findPidByPackage(target);
        if (!found) {
            std::fprintf(stderr, "findPidByPackage(%s) failed: errno=%d (%s)\n",
                         target.c_str(), errno, std::strerror(errno));
            return 4;
        }
        pid = *found;
        std::printf("package: %s -> pid %d\n", target.c_str(), static_cast<int>(pid));
    }
    if (pid <= 0) {
        std::fprintf(stderr, "invalid pid\n");
        return 4;
    }
    driver.setTarget(pid);

    // ── 3. 内存读写 ──────────────────────────────────────────
    step(3, "内存读写");
    auto base = driver.memory.getModuleBase(module);
    if (!base) {
        std::fprintf(stderr, "getModuleBase(%s) failed: errno=%d\n", module.c_str(), errno);
        return 5;
    }
    std::printf("base %s = 0x%llx\n", module.c_str(),
                static_cast<unsigned long long>(*base));

    // 读 ELF 头前 16 字节（验证读取通路）
    uint8_t head[16] = {0};
    if (driver.memory.read(*base, head, sizeof(head))) {
        std::printf("read 16B: ");
        for (int i = 0; i < 16; ++i) std::printf("%02x ", head[i]);
        std::printf("\n");
    } else {
        std::printf("read 16B: FAIL (errno=%d)\n", errno);
        return 6;
    }

    // 模板化读 u32（ELF magic）
    if (auto magic = driver.memory.read<uint32_t>(*base)) {
        std::printf("read<u32> ELF magic = 0x%08x %s\n", *magic,
                    (*magic == 0x464c457f) ? "(ELF, OK)" : "(not ELF)");
    }

    // 写后读回校验：把读到的值原样写回（写入通路验证，不污染目标）
    uint64_t scratch = 0;
    if (driver.memory.read(*base, &scratch, sizeof(scratch))) {
        bool w = driver.memory.write(*base, &scratch, sizeof(scratch));
        std::printf("write 8B (same value): %s\n", ok(w));
        uint64_t readback = 0;
        if (w && driver.memory.read(*base, &readback, sizeof(readback))) {
            std::printf("readback match: %s\n", ok(readback == scratch));
        }
    }

    // 批量读
    std::vector<uint64_t> addrs = {
        *base, *base + 8, *base + 16, *base + 24,
    };
    auto vals = driver.memory.multiRead(addrs);
    std::printf("multiRead %zu ptrs -> got %zu\n", addrs.size(), vals.size());
    for (size_t i = 0; i < vals.size(); ++i) {
        std::printf("  [%zu] 0x%llx -> 0x%016llx\n", i,
                    static_cast<unsigned long long>(addrs[i]),
                    static_cast<unsigned long long>(vals[i]));
    }

    // TLS
    if (auto tls = driver.memory.getTls())
        std::printf("getTls = 0x%llx\n", static_cast<unsigned long long>(*tls));

    // ── 4. 硬件断点（仅 hwbpAvailable 时）────────────────────
    step(4, "硬件断点");
    if (!driver.hwbpAvailable()) {
        std::printf("HWBP unavailable (kernel lacks support or ABI mismatch) — skip\n");
    } else {
        auto caps = driver.hwbp.caps();
        if (caps) {
            std::printf("caps: brps=%u wrps=%u slots=%u max_overrides=%u hit=%u req=%u fp=%u\n",
                        caps->num_brps, caps->num_wrps, caps->ring_slots,
                        caps->max_overrides, caps->hit_bytes,
                        caps->install_req_bytes, caps->fp_ready);
            std::printf("flags_supported=0x%x abi_gen=%u\n",
                        DRV_HWBP_CAPS_FLAGS(caps->flags_supported),
                        DRV_HWBP_CAPS_GEN(caps->flags_supported));
        }

        if (!unsafe) {
            std::printf("跳过：需要 --unsafe（会在目标模块基址下执行断点并改寄存器）\n");
        } else {
            // 把断点下在模块基址：只是演示 API 形状，实际应当传一个真的会被执行的函数地址。
            // 基址处是 ELF 头，不是可执行指令，所以这道断点不会真正命中。
            std::vector<drv_hwbp_reg_override> ov(1);
            ov[0].kind = DRV_HWBP_REG_X;
            ov[0].index = 0;
            ov[0].value = 0;

            const uint64_t bpAddr = *base;
            bool inst = driver.hwbp.install(bpAddr, ov, /*passThrough=*/false,
                                            DRV_HWBP_TYPE_X, DRV_HWBP_LEN_EXECUTE,
                                            DRV_HWBP_FLAG_TIMING_BYPASS);
            std::printf("hwbp.install @ 0x%llx: %s\n",
                        static_cast<unsigned long long>(bpAddr), ok(inst));

            if (inst) {
                auto hits = driver.hwbp.getHits(bpAddr, 8);
                std::printf("getHits -> %zu\n", hits.size());
                for (const auto& h : hits) {
                    std::printf("  hit pc=0x%016llx sp=0x%016llx ts=%llu\n",
                                static_cast<unsigned long long>(h.pc),
                                static_cast<unsigned long long>(h.sp),
                                static_cast<unsigned long long>(h.timestamp_ns));
                }

                bool s = driver.hwbp.setSample(bpAddr, 10);
                std::printf("setSample(every=10): %s\n", ok(s));

                bool c = driver.hwbp.setCondition(bpAddr, 0, DRV_HWBP_COND_EQ, 0x1234);
                std::printf("setCondition(X0==0x1234): %s\n", ok(c));

                bool rm = driver.hwbp.remove(bpAddr);
                std::printf("hwbp.remove: %s\n", ok(rm));
            }
            (void)driver.hwbp.clearAll();
        }
    }

    // ── 5. PTE hook（用户态函数常返值）───────────────────────
    step(5, "PTE hook");
    if (!unsafe) {
        std::printf("跳过：需要 --unsafe（会改写目标进程某函数的返回值）\n");
    } else {
        // 注意：addr 必须是目标进程内一个可写的函数地址。
        // 这里用模块基址演示 API 形状；基址是 ELF 头，把常返桩写进去会损坏模块页面。
        const uint64_t fn = *base;
        bool h = driver.pteHook.returnConst<uint32_t>(fn, 1u);
        std::printf("pteHook.returnConst<uint32>(0x%llx, 1): %s\n",
                    static_cast<unsigned long long>(fn), ok(h));
        if (h) {
            bool rm = driver.pteHook.remove(fn);
            std::printf("pteHook.remove: %s\n", ok(rm));
        }
        (void)driver.pteHook.clearAll();
    }

    // ── 6. 隐藏 ──────────────────────────────────────────────
    step(6, "隐藏 PID / 文件名");
    {
        bool p = driver.hidePid.add(pid);
        std::printf("hidePid.add(%d): %s\n", static_cast<int>(pid), ok(p));
        auto lst = driver.hidePid.list();
        std::printf("hidePid.list -> %zu 条:", lst.size());
        for (pid_t x : lst) std::printf(" %d", static_cast<int>(x));
        std::printf("\n");
        if (p) {
            bool np = driver.hidePid.remove(pid);
            std::printf("hidePid.remove: %s\n", ok(np));
        }

        bool n = driver.hideName.add("hook_demo_marker");
        std::printf("hideName.add: %s\n", ok(n));
        if (n) {
            bool nr = driver.hideName.remove("hook_demo_marker");
            std::printf("hideName.remove: %s\n", ok(nr));
        }
    }

    // ── 7. 触摸注入 ──────────────────────────────────────────
    step(7, "触摸注入");
    {
        bool d = driver.touch.down(0, 100, 200, 50);
        bool m = driver.touch.move(0, 120, 220);
        bool u = driver.touch.up(0);
        std::printf("touch.down/move/up: %d/%d/%d %s\n", d, m, u, ok(d && m && u));
    }

    // ── 8. 其他子系统 ────────────────────────────────────────
    step(8, "其他子系统（可选）");
    std::printf("findTaskByComm(\"surfaceflinger\"): %s\n",
                driver.findTaskByComm("surfaceflinger") ? "found" : "not found");

    if (driver.gyro.bindAuto()) {
        std::printf("gyro.bindAuto: armed\n");
        driver.gyro.write(0.5f, 0.0f, true);
        driver.gyro.write(0.0f, 0.0f, false);
        std::printf("gyro.write: cycled\n");
    } else {
        std::printf("gyro.bindAuto: unavailable\n");
    }

    // ── 9. 清理 ──────────────────────────────────────────────
    step(9, "清理");
    driver.close();
    std::printf("driver.close: done\n");

    std::printf("\n=== 全部步骤完成 ===\n");
    return 0;
}
