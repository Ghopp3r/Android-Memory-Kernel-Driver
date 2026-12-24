// memory_scanner.cpp —— 内核级内存搜索器
// 用 my-driver.ko 内核驱动读写目标进程内存，做类似 GG 的搜索
// 用法: memory_scanner <pid|包名> <值类型> <搜索值> [新值]
//   值类型: i32 i64 f32 f64 u32
//   例: memory_scanner com.tencent.tmgp.sgame i32 100
//   例: memory_scanner 28425 f32 3.14 2.71   (搜到后改成 2.71)

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <string>
#include <unistd.h>

#include "Driver.h"

// 使用 Driver.h 里已声明的全局 driver 实例

struct Hit {
    uint64_t addr;
    uint64_t value;
};

// 读一个 VMA 的所有数据（分块，块 1MB）
static bool readVmaFull(uint64_t start, uint64_t end, std::vector<uint8_t>& out) {
    out.clear();
    out.resize(end - start);
    const size_t CHUNK = 1 << 20; // 1MB
    size_t done = 0;
    while (done < out.size()) {
        size_t n = std::min(CHUNK, out.size() - done);
        if (!driver.memory.read(start + done, out.data() + done, n)) {
            return false; // 该段不可读
        }
        done += n;
    }
    return true;
}

// 搜索 32 位值
static void scan32(const std::vector<uint8_t>& buf, uint64_t base,
                   uint32_t target, std::vector<Hit>& hits) {
    for (size_t i = 0; i + 4 <= buf.size(); i += 4) {
        uint32_t v;
        std::memcpy(&v, buf.data() + i, 4);
        if (v == target) {
            hits.push_back({base + i, v});
        }
    }
}

// 搜索 64 位值
static void scan64(const std::vector<uint8_t>& buf, uint64_t base,
                   uint64_t target, std::vector<Hit>& hits) {
    for (size_t i = 0; i + 8 <= buf.size(); i += 8) {
        uint64_t v;
        std::memcpy(&v, buf.data() + i, 8);
        if (v == target) {
            hits.push_back({base + i, v});
        }
    }
}

// 搜索 float
static void scanFloat(const std::vector<uint8_t>& buf, uint64_t base,
                      float target, std::vector<Hit>& hits) {
    for (size_t i = 0; i + 4 <= buf.size(); i += 4) {
        float v;
        std::memcpy(&v, buf.data() + i, 4);
        if (v == target) {
            hits.push_back({base + i, (uint64_t)v});
        }
    }
}

static pid_t resolvePid(const std::string& s) {
    bool digits = !s.empty();
    for (char c : s) if (!std::isdigit((unsigned char)c)) { digits = false; break; }
    if (digits) return (pid_t)std::atoi(s.c_str());
    auto found = driver.findPidByPackage(s);
    return found ? *found : 0;
}

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr,
            "usage: %s <pid|pkg> <i32|i64|u32|f32|f64> <value> [newvalue]\n"
            "  e.g. %s com.tencent.tmgp.sgame i32 100\n"
            "  e.g. %s 28425 f32 3.14 2.71\n",
            argv[0], argv[0], argv[0]);
        return 1;
    }

    std::string targetStr = argv[1];
    std::string type = argv[2];
    std::string valueStr = argv[3];
    bool hasNewValue = argc >= 5;

    // 打开驱动
    if (!driver.open()) {
        std::fprintf(stderr, "driver.open failed: errno=%d\n", errno);
        return 3;
    }
    std::printf("[+] driver.open ok\n");

    pid_t pid = resolvePid(targetStr);
    if (!pid) {
        std::fprintf(stderr, "[-] target not found: %s\n", targetStr.c_str());
        return 4;
    }
    std::printf("[+] target pid: %d\n", pid);
    driver.setTarget(pid);

    // 枚举 VMA
    auto vmas = driver.memory.dumpVmas();
    if (vmas.empty()) {
        std::fprintf(stderr, "[-] dumpVmas returned nothing (setTarget first?)\n");
        return 6;
    }
    std::printf("[+] %zu VMAs\n", vmas.size());

    // 解析搜索值
    uint64_t targetU64 = 0;
    uint32_t targetU32 = 0;
    float targetF32 = 0;
    bool isF = false, is32 = false;

    if (type == "i32" || type == "u32") {
        targetU32 = (uint32_t)std::strtoull(valueStr.c_str(), nullptr, 0);
        is32 = true;
    } else if (type == "i64") {
        targetU64 = std::strtoull(valueStr.c_str(), nullptr, 0);
    } else if (type == "f32") {
        targetF32 = std::strtof(valueStr.c_str(), nullptr);
        isF = true; is32 = true;
    } else if (type == "f64") {
        double d = std::strtod(valueStr.c_str(), nullptr);
        std::memcpy(&targetU64, &d, 8);
    } else {
        std::fprintf(stderr, "[-] unknown type: %s\n", type.c_str());
        return 7;
    }

    std::printf("[*] scanning for %s=%s ...\n", type.c_str(), valueStr.c_str());

    // 扫描每个可读 VMA
    std::vector<Hit> hits;
    std::vector<uint8_t> buf;
    uint64_t scannedBytes = 0;
    int scannedRegions = 0;

    for (const auto& vma : vmas) {
        uint64_t size = vma.end - vma.start;
        if (size > 256ULL << 20) continue; // 跳过 >256MB 的大段（如匿名大映射）
        if (size < 4) continue;

        if (!readVmaFull(vma.start, vma.end, buf)) {
            continue; // 不可读段跳过
        }
        scannedRegions++;
        scannedBytes += size;

        if (isF) {
            scanFloat(buf, vma.start, targetF32, hits);
        } else if (is32) {
            scan32(buf, vma.start, targetU32, hits);
        } else {
            scan64(buf, vma.start, targetU64, hits);
        }

        if (hits.size() > 100000) break; // 结果上限
    }

    std::printf("[+] scanned %llu MB across %d regions\n",
                (unsigned long long)(scannedBytes >> 20), scannedRegions);
    std::printf("[+] %zu hit(s)\n", hits.size());

    for (size_t i = 0; i < hits.size() && i < 200; i++) {
        std::printf("    hit[%zu] 0x%016llx = %llu\n", i,
                    (unsigned long long)hits[i].addr,
                    (unsigned long long)hits[i].value);
    }
    if (hits.size() > 200) {
        std::printf("    ... and %zu more (use a more specific value)\n", hits.size() - 200);
    }

    // 如果有新值，写入前 N 个命中
    if (hasNewValue && !hits.empty()) {
        size_t nWrite = std::min<size_t>(hits.size(), 200);
        std::printf("[*] writing new value to %zu address(es)...\n", nWrite);

        if (isF) {
            float nv = std::strtof(argv[4], nullptr);
            for (size_t i = 0; i < nWrite; i++) {
                driver.memory.write(hits[i].addr, &nv, 4);
            }
        } else if (is32) {
            uint32_t nv = (uint32_t)std::strtoull(argv[4], nullptr, 0);
            for (size_t i = 0; i < nWrite; i++) {
                driver.memory.write(hits[i].addr, &nv, 4);
            }
        } else {
            uint64_t nv = std::strtoull(argv[4], nullptr, 0);
            for (size_t i = 0; i < nWrite; i++) {
                driver.memory.write(hits[i].addr, &nv, 8);
            }
        }
        std::printf("[+] write done\n");
    }

    return 0;
}
