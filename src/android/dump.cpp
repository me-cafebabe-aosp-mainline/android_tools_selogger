/*
 * SPDX-FileCopyrightText: The LineageOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "android/dump.h"

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/parseint.h>
#include <android-base/strings.h>
#include <sys/klog.h>
#include <sys/stat.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <filesystem>

#include "analyze/policy_db.h"
#include "analyze/report.h"
#include "analyze/rulegen.h"
#include "analyze/type_info.h"
#include "android/control.h"
#include "android/device_info.h"
#include "avc.h"
#include "config.h"
#include "journal.h"
#include "label/labeler.h"

namespace selogger {

namespace {

constexpr char kDefaultOutDir[] = "/data/local/tmp/selogger-dump";

constexpr char kDumpUsage[] =
        "Usage: selogger dump [--out-dir DIR | --stdout | --raw]\n"
        "                 [--kernel-log FILE]... [--no-kernel-log]\n"
        "\n"
        "  --out-dir DIR     write the files to DIR (default /data/local/tmp/selogger-dump)\n"
        "  --stdout          print the files instead, each after a \"==> name <==\" line\n"
        "  --raw             print the collected denials, one per line, and nothing else\n"
        "  --kernel-log FILE also parse this kernel log or pstore console dump\n"
        "  --no-kernel-log   do not read dmesg or pstore (still reads --kernel-log)\n";

struct Options {
    std::string out_dir = kDefaultOutDir;
    bool to_stdout = false;
    bool raw = false;
    bool scan_kernel_log = true;
    std::vector<std::string> kernel_logs;
};

bool ParseOptions(const std::vector<std::string>& args, Options* options) {
    for (size_t i = 0; i < args.size(); i++) {
        if (args[i] == "--out-dir" && i + 1 < args.size()) {
            options->out_dir = args[++i];
        } else if (args[i] == "--stdout") {
            options->to_stdout = true;
        } else if (args[i] == "--raw") {
            options->raw = true;
        } else if (args[i] == "--kernel-log" && i + 1 < args.size()) {
            options->kernel_logs.push_back(args[++i]);
        } else if (args[i] == "--no-kernel-log") {
            options->scan_kernel_log = false;
        } else {
            return false;
        }
    }
    return true;
}

// Merges avc lines from text into the table. boot_id distinguishes a
// previous boot's pstore from the current dmesg so `boots` can move.
size_t MergeLogText(TupleTable* table, std::string_view text, const std::string& boot_id,
                    int64_t now) {
    auto denials = ScanLogForAvc(text);
    for (const AvcDenial& denial : denials) table->Add(denial, {now, boot_id});
    return denials.size();
}

size_t MergeLogFile(TupleTable* table, const std::string& path, const std::string& boot_id,
                    int64_t now) {
    std::string text;
    if (!android::base::ReadFileToString(path, &text)) return 0;
    return MergeLogText(table, text, boot_id, now);
}

// logd drops old events; dmesg and pstore still hold boot denials.
size_t MergeDefaultKernelLogs(TupleTable* table, int64_t now) {
    size_t added = 0;
    added += MergeLogFile(table, "/sys/fs/pstore/console-ramoops-0", "pstore", now);
    added += MergeLogFile(table, "/sys/fs/pstore/console-ramoops", "pstore", now);

    int size = klogctl(KLOG_SIZE_BUFFER, nullptr, 0);
    if (size > 0) {
        std::string text(static_cast<size_t>(size), '\0');
        int n = klogctl(KLOG_READ_ALL, text.data(), size);
        if (n > 0) {
            text.resize(static_cast<size_t>(n));
            added += MergeLogText(table, text, ReadBootId(), now);
        }
    }
    return added;
}

// The platform version CIL names are suffixed with, e.g. "202604".
std::string PlatformVersion() {
    std::string version;
    if (!android::base::ReadFileToString("/vendor/etc/selinux/plat_sepolicy_vers.txt", &version))
        return "";
    return android::base::Trim(version);
}

PolicyDb LoadPolicy() {
    PolicyDb db(PlatformVersion());
    struct CilFile {
        const char* path;
        PolicyOrigin origin;
    };
    const CilFile kFiles[] = {
            {"/system/etc/selinux/plat_sepolicy.cil", PolicyOrigin::kPlatform},
            {"/system_ext/etc/selinux/system_ext_sepolicy.cil", PolicyOrigin::kPlatform},
            {"/product/etc/selinux/product_sepolicy.cil", PolicyOrigin::kPlatform},
            {"/vendor/etc/selinux/vendor_sepolicy.cil", PolicyOrigin::kVendor},
            {"/odm/etc/selinux/odm_sepolicy.cil", PolicyOrigin::kVendor},
    };
    size_t loaded = 0;
    for (const CilFile& file : kFiles) {
        std::string text;
        if (!android::base::ReadFileToString(file.path, &text)) continue;
        db.AddCil(text, file.origin);
        loaded++;
    }
    if (loaded == 0) {
        LOG(WARNING)
                << "No CIL files readable: attributes, private types and genfs labels are unknown";
    }
    return db;
}

bool WriteFiles(const std::string& out_dir, const std::map<std::string, std::string>& files) {
    std::error_code error;
    // Start from nothing, so files of an earlier dump do not stay behind.
    std::filesystem::remove_all(out_dir, error);
    for (const auto& [name, content] : files) {
        std::filesystem::path path = std::filesystem::path(out_dir) / name;
        std::filesystem::create_directories(path.parent_path(), error);
        if (error) {
            LOG(ERROR) << "Cannot create " << path.parent_path() << ": " << error.message();
            return false;
        }
        if (!android::base::WriteStringToFile(content, path.string())) {
            PLOG(ERROR) << "Cannot write " << path;
            return false;
        }
    }
    return true;
}

}  // namespace

int RunDump(const std::vector<std::string>& args) {
    Options options;
    if (!ParseOptions(args, &options)) {
        fputs(kDumpUsage, stderr);
        return 1;
    }

    Config config = LoadConfig(kDefaultConfigPath);
    // Counters of known denials are written rarely; ask the daemon for what
    // it holds. Without a daemon the journal is all there is.
    SendControlCommand(config.state_dir, "flush");

    TupleTable table(1000000, 256);
    JournalMeta meta;
    if (!Journal(config.journal_path()).Load(&table, &meta)) {
        LOG(WARNING) << "Cannot read " << config.journal_path();
    }

    int64_t now = time(nullptr);
    size_t from_klog = 0;
    if (options.scan_kernel_log) from_klog += MergeDefaultKernelLogs(&table, now);
    for (const std::string& path : options.kernel_logs) {
        from_klog += MergeLogFile(&table, path, "klog", now);
    }
    if (from_klog > 0) {
        LOG(INFO) << "Merged " << from_klog << " denials from kernel log / pstore";
    }

    std::vector<Tuple> collected;
    for (const auto& [key, tuple] : table.tuples()) collected.push_back(tuple);
    std::sort(collected.begin(), collected.end(),
              [](const Tuple& a, const Tuple& b) { return a.key < b.key; });
    if (collected.empty()) {
        fputs("selogger: nothing has been collected\n", stderr);
        return 1;
    }

    if (options.raw) {
        fputs(FormatTuples(collected).c_str(), stdout);
        return 0;
    }

    PolicyDb policy = LoadPolicy();
    AndroidDeviceInfo device;
    LabelResult labels = RunLabelers(collected, device, &policy);
    PolicyTypes types(&policy, labels.plan.new_types);
    RuleSet rules = GenerateRules(labels.tuples, types, &policy);
    auto files = BuildOutputFiles({collected, labels.plan, rules,
                                   meta.lost_boot == ReadBootId() ? meta.kernel_lost : 0,
                                   from_klog});

    if (options.to_stdout) {
        for (const auto& [name, content] : files)
            printf("==> %s <==\n%s\n", name.c_str(), content.c_str());
        return 0;
    }
    if (!WriteFiles(options.out_dir, files)) return 1;
    printf("Wrote %zu files for %zu kinds of denials to %s\nRead %s/REVIEW.md first.\n",
           files.size(), collected.size(), options.out_dir.c_str(), options.out_dir.c_str());
    return 0;
}

}  // namespace selogger
