//
//  anim_sniffer.m
//  Cyanide
//
//  Read-only Objective-C runtime inspector for SpringBoard app open/close
//  animation settings, classes, ivars, and methods.
//

#import "anim_sniffer.h"
#import "remote_objc.h"
#import "../TaskRop/RemoteCall.h"
#import "../LogTextView.h"

#import <sys/sysctl.h>
#import <string.h>
#import <stdlib.h>
#import <stdint.h>
#import <stdbool.h>
#import <stdio.h>

static const size_t kScratchSize = 512;
static const int kMaxDepth = 4;
static const int kMaxVisited = 220;
static const int kMaxIvarsPerClass = 260;
static const int kMaxMethodsFast = 180;
static const int kMaxMethodsDeep = 350;
static const int kMaxClassesPerImage = 2000;

NSString *anim_sniffer_report_path(void)
{
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    return [docs stringByAppendingPathComponent:@"sb_anim_sniff.txt"];
}

static NSString *sn_sysctl_str(const char *name)
{
    size_t sz = 0;
    if (sysctlbyname(name, NULL, &sz, NULL, 0) != 0 || sz == 0) return @"?";
    char *buf = calloc(1, sz + 1);
    if (!buf) return @"?";
    NSString *out = @"?";
    if (sysctlbyname(name, buf, &sz, NULL, 0) == 0) {
        out = [NSString stringWithUTF8String:buf] ?: @"?";
    }
    free(buf);
    return out;
}

static bool sn_plausible_heap_obj(uint64_t ptr)
{
    // A19 Pro userland MTE logical tags occupy bits 59:56 (0x00..0x0f).
    // Clear only that nibble for the range/alignment check while keeping the
    // full tagged pointer intact for dereferences and ObjC runtime calls.
    uint64_t untagged = ptr & 0xF0FFFFFFFFFFFFFFULL;
    if (untagged < 0x100000000ULL) return false;
    if ((untagged & 0xFFFF000000000000ULL) != 0) return false;
    if ((untagged & 0x7ULL) != 0) return false;
    return true;
}

typedef struct {
    uint64_t scratch;
    uint64_t ptrBuf;
    uint64_t calls;
    uint64_t errors;
    bool deepScan;
} SniffCtx;

// Copies a C string (often in dyld_shared_cache, which shmem cannot map
// directly) through our remote heap scratch buffer before reading locally.
static bool sn_copy_cstr(SniffCtx *ctx, uint64_t remoteStr, char *out, size_t outCap)
{
    if (!out || outCap == 0) return false;
    out[0] = '\0';
    if (!remoteStr || !ctx->scratch) return false;
    size_t copyLen = outCap < kScratchSize ? outCap : kScratchSize;
    ctx->calls++;
    r_dlsym_call(R_TIMEOUT, "strlcpy", ctx->scratch, remoteStr, copyLen, 0, 0, 0, 0, 0);
    if (!r_last_call_ok()) {
        ctx->errors++;
        return false;
    }
    return remote_read_string(ctx->scratch, out, copyLen);
}

static bool sn_str_matches_any(const char *haystack, const char *const *needles)
{
    if (!haystack || !haystack[0]) return false;
    for (int i = 0; needles[i]; i++) {
        if (strcasestr(haystack, needles[i]) != NULL) return true;
    }
    return false;
}

static bool sn_class_name(SniffCtx *ctx, uint64_t cls, char *out, size_t outCap)
{
    if (!cls) {
        if (outCap) out[0] = '\0';
        return false;
    }
    ctx->calls++;
    uint64_t namePtr = r_dlsym_call(R_TIMEOUT, "class_getName", cls, 0, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !namePtr) return false;
    return sn_copy_cstr(ctx, namePtr, out, outCap);
}

static bool sn_obj_class_name(SniffCtx *ctx, uint64_t obj, char *out, size_t outCap)
{
    if (!sn_plausible_heap_obj(obj)) {
        if (outCap) out[0] = '\0';
        return false;
    }
    ctx->calls++;
    uint64_t cls = r_dlsym_call(R_TIMEOUT, "object_getClass", obj, 0, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !r_is_objc_ptr(cls)) return false;
    return sn_class_name(ctx, cls, out, outCap);
}

static uint64_t sn_superclass(SniffCtx *ctx, uint64_t cls)
{
    if (!cls) return 0;
    ctx->calls++;
    uint64_t sup = r_dlsym_call(R_TIMEOUT, "class_getSuperclass", cls, 0, 0, 0, 0, 0, 0, 0);
    return r_last_call_ok() ? sup : 0;
}

static void sn_dump_superchain(SniffCtx *ctx, uint64_t cls, NSMutableString *out)
{
    uint64_t cur = sn_superclass(ctx, cls);
    int depth = 0;
    while (cur && depth < 10) {
        char buf[160] = {0};
        if (!sn_class_name(ctx, cur, buf, sizeof(buf))) break;
        [out appendFormat:@" -> %s", buf];
        if (strcmp(buf, "NSObject") == 0) break;
        cur = sn_superclass(ctx, cur);
        depth++;
    }
}

static void sn_format_scalar(uint64_t addr, const char *type, NSMutableString *out)
{
    if (!addr || !type || !type[0]) return;
    switch (type[0]) {
        case 'B':
        case 'c': {
            uint8_t v = 0;
            if (remote_read(addr, &v, 1)) {
                [out appendFormat:@" = %u (%s)", (unsigned)v, v ? "YES" : "NO"];
            }
            break;
        }
        case 'i':
        case 'l': {
            int32_t v = 0;
            if (remote_read(addr, &v, 4)) {
                [out appendFormat:@" = %d", v];
            }
            break;
        }
        case 'I': {
            uint32_t v = 0;
            if (remote_read(addr, &v, 4)) {
                [out appendFormat:@" = %u", v];
            }
            break;
        }
        case 'q': {
            int64_t v = 0;
            if (remote_read(addr, &v, 8)) {
                [out appendFormat:@" = %lld", (long long)v];
            }
            break;
        }
        case 'Q': {
            uint64_t v = 0;
            if (remote_read(addr, &v, 8)) {
                [out appendFormat:@" = %llu (0x%llx)", (unsigned long long)v, (unsigned long long)v];
            }
            break;
        }
        case 'f': {
            float v = 0.0f;
            if (remote_read(addr, &v, 4)) {
                [out appendFormat:@" = %.5f", (double)v];
            }
            break;
        }
        case 'd': {
            double v = 0.0;
            if (remote_read(addr, &v, 8)) {
                [out appendFormat:@" = %.5f", v];
            }
            break;
        }
        default:
            break;
    }
}

static bool sn_is_interesting_child_class(const char *clsName)
{
    if (!clsName || !clsName[0]) return false;
    // Skip foundation containers, unrelated editors, and noisy leaf classes.
    if (strncmp(clsName, "NS", 2) == 0 ||
        strncmp(clsName, "__NS", 4) == 0 ||
        strncmp(clsName, "CF", 2) == 0 ||
        strncmp(clsName, "OS_", 3) == 0 ||
        strstr(clsName, "FrameRate") != NULL ||
        strstr(clsName, "PullToSearch") != NULL ||
        strstr(clsName, "Widget") != NULL ||
        strstr(clsName, "Editing") != NULL ||
        strstr(clsName, "Resizing") != NULL ||
        strstr(clsName, "AppLibrary") != NULL ||
        strstr(clsName, "Legibility") != NULL ||
        strstr(clsName, "LibraryPod") != NULL ||
        strstr(clsName, "LibraryWave") != NULL ||
        strstr(clsName, "LibraryIndicator") != NULL ||
        strstr(clsName, "SystemAperture") != NULL ||
        strstr(clsName, "Windowing") != NULL ||
        strstr(clsName, "FloatingSwitcher") != NULL ||
        strstr(clsName, "CenterWindow") != NULL ||
        strstr(clsName, "SceneRelevancy") != NULL ||
        strstr(clsName, "DashBoard") != NULL) {
        return false;
    }
    return strstr(clsName, "Settings") != NULL ||
           strstr(clsName, "Behavior") != NULL ||
           strstr(clsName, "Animation") != NULL ||
           strstr(clsName, "Zoom") != NULL ||
           strstr(clsName, "Switcher") != NULL ||
           strstr(clsName, "Glass") != NULL ||
           strstr(clsName, "Solarium") != NULL ||
           strstr(clsName, "Crossfade") != NULL ||
           strstr(clsName, "Launch") != NULL ||
           strstr(clsName, "Suspend") != NULL;
}

static void sn_dump_class_ivars(SniffCtx *ctx,
                                uint64_t cls,
                                uint64_t liveObj,
                                int depth,
                                NSMutableSet<NSNumber *> *visited,
                                NSMutableSet<NSString *> *dumpedClasses,
                                NSMutableString *out,
                                bool recurseSettings)
{
    if (!cls) return;
    if (liveObj) {
        if (!sn_plausible_heap_obj(liveObj)) return;
        NSNumber *key = @(liveObj);
        if ([visited containsObject:key]) {
            [out appendFormat:@"%*s(already visited 0x%llx)\n", depth * 2, "", liveObj];
            return;
        }
        if ((int)visited.count >= kMaxVisited) {
            [out appendFormat:@"%*s(visited cap reached)\n", depth * 2, ""];
            return;
        }
        [visited addObject:key];
    }

    uint64_t curCls = cls;
    int superLevels = 0;
    while (curCls && superLevels < 4) {
        char curName[160] = {0};
        if (!sn_class_name(ctx, curCls, curName, sizeof(curName))) break;
        if (strcmp(curName, "NSObject") == 0 ||
            strcmp(curName, "PTSettings") == 0) {
            break;
        }
        if (curName[0]) {
            [dumpedClasses addObject:[NSString stringWithUTF8String:curName]];
        }

        if (!ctx->ptrBuf) break;
        remote_write64(ctx->ptrBuf, 0);
        ctx->calls++;
        uint64_t list = r_dlsym_call(R_TIMEOUT, "class_copyIvarList", curCls, ctx->ptrBuf, 0, 0, 0, 0, 0, 0);
        if (!r_last_call_ok() || !list) {
            if (!recurseSettings) break;
            curCls = sn_superclass(ctx, curCls);
            superLevels++;
            continue;
        }
        uint32_t count = 0;
        remote_read(ctx->ptrBuf, &count, sizeof(count));
        if (count > kMaxIvarsPerClass) count = kMaxIvarsPerClass;

        uint64_t *ivars = count ? calloc(count, sizeof(uint64_t)) : NULL;
        if (ivars && remote_read(list, ivars, (uint64_t)count * sizeof(uint64_t))) {
            if (superLevels > 0 && count > 0) {
                [out appendFormat:@"%*s[super %s]\n", depth * 2, "", curName];
            }
            for (uint32_t i = 0; i < count; i++) {
                uint64_t iv = ivars[i];
                if (!iv) continue;
                char name[160] = {0};
                char type[160] = {0};
                ctx->calls++;
                uint64_t namePtr = r_dlsym_call(R_TIMEOUT, "ivar_getName", iv, 0, 0, 0, 0, 0, 0, 0);
                if (namePtr) sn_copy_cstr(ctx, namePtr, name, sizeof(name));
                ctx->calls++;
                uint64_t typePtr = r_dlsym_call(R_TIMEOUT, "ivar_getTypeEncoding", iv, 0, 0, 0, 0, 0, 0, 0);
                if (typePtr) sn_copy_cstr(ctx, typePtr, type, sizeof(type));
                ctx->calls++;
                uint64_t offset = r_dlsym_call(R_TIMEOUT, "ivar_getOffset", iv, 0, 0, 0, 0, 0, 0, 0);

                [out appendFormat:@"%*s- %s (%s) @ +0x%llx",
                 depth * 2, "", name[0] ? name : "?", type[0] ? type : "?", offset];

                uint64_t childObj = 0;
                char childClsName[160] = {0};
                bool isObjectType = (type[0] == '@' && type[1] != '?');
                if (liveObj && offset > 0 && offset < 0x10000) {
                    if (isObjectType) {
                        uint64_t ptr = 0;
                        if (remote_read(liveObj + offset, &ptr, 8)) {
                            if (sn_plausible_heap_obj(ptr)) {
                                if (type[1] == '"') {
                                    sn_obj_class_name(ctx, ptr, childClsName, sizeof(childClsName));
                                    [out appendFormat:@" -> %s (0x%llx)",
                                     childClsName[0] ? childClsName : "?", ptr];
                                    childObj = ptr;
                                } else {
                                    [out appendFormat:@" -> obj (0x%llx)", ptr];
                                }
                            } else if (ptr == 0) {
                                [out appendString:@" -> nil"];
                            } else {
                                [out appendFormat:@" -> raw (0x%llx)", ptr];
                            }
                        }
                    } else {
                        sn_format_scalar(liveObj + offset, type, out);
                    }
                }
                [out appendString:@"\n"];

                if (recurseSettings && childObj && depth < kMaxDepth &&
                    sn_is_interesting_child_class(childClsName)) {
                    // Skip unrelated switcher sub-animations to keep the dump fast and focused.
                    bool skipByName =
                        strstr(name, "splitView") != NULL ||
                        strstr(name, "SplitView") != NULL ||
                        strstr(name, "swapAppSides") != NULL ||
                        strstr(name, "alertCardified") != NULL ||
                        strstr(name, "alertBar") != NULL ||
                        strstr(name, "siriSwipe") != NULL ||
                        strstr(name, "reopenButton") != NULL ||
                        strstr(name, "bannerUnfurl") != NULL ||
                        strstr(name, "continuityBanner") != NULL ||
                        strstr(name, "slideOver") != NULL ||
                        strstr(name, "SlideOver") != NULL ||
                        strstr(name, "fullScreenToPeek") != NULL ||
                        strstr(name, "arcSwipe") != NULL ||
                        strstr(name, "stackedSwitcher") != NULL ||
                        strstr(name, "SmallWidget") != NULL ||
                        strstr(name, "MediumWidget") != NULL ||
                        strstr(name, "LargeWidget") != NULL ||
                        strstr(name, "folder") != NULL ||
                        strstr(name, "Folder") != NULL ||
                        strstr(name, "library") != NULL ||
                        strstr(name, "Library") != NULL ||
                        strstr(name, "unlock") != NULL ||
                        strstr(name, "reducedMotion") != NULL ||
                        strstr(name, "ReduceMotion") != NULL;
                    if (!skipByName) {
                        ctx->calls++;
                        uint64_t childCls = r_dlsym_call(R_TIMEOUT, "object_getClass", childObj, 0, 0, 0, 0, 0, 0, 0);
                        if (r_last_call_ok() && r_is_objc_ptr(childCls)) {
                            sn_dump_class_ivars(ctx, childCls, childObj, depth + 1,
                                                visited, dumpedClasses, out, true);
                        }
                    }
                }
            }
        }
        free(ivars);
        r_free(list);

        if (!recurseSettings) break;
        curCls = sn_superclass(ctx, curCls);
        superLevels++;
    }
}

static void sn_dump_matching_methods(SniffCtx *ctx,
                                     uint64_t cls,
                                     const char *const *keywords,
                                     NSMutableString *out)
{
    if (!cls || !ctx->ptrBuf) return;
    remote_write64(ctx->ptrBuf, 0);
    ctx->calls++;
    uint64_t list = r_dlsym_call(R_TIMEOUT, "class_copyMethodList", cls, ctx->ptrBuf, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !list) return;
    uint32_t count = 0;
    remote_read(ctx->ptrBuf, &count, sizeof(count));
    uint32_t maxScan = ctx->deepScan ? kMaxMethodsDeep : kMaxMethodsFast;
    uint32_t scan = count > maxScan ? maxScan : count;
    uint64_t *methods = scan ? calloc(scan, sizeof(uint64_t)) : NULL;
    if (methods && remote_read(list, methods, (uint64_t)scan * sizeof(uint64_t))) {
        int shown = 0;
        for (uint32_t i = 0; i < scan; i++) {
            uint64_t m = methods[i];
            if (!m) continue;
            ctx->calls++;
            uint64_t sel = r_dlsym_call(R_TIMEOUT, "method_getName", m, 0, 0, 0, 0, 0, 0, 0);
            if (!sel) continue;
            ctx->calls++;
            uint64_t selPtr = r_dlsym_call(R_TIMEOUT, "sel_getName", sel, 0, 0, 0, 0, 0, 0, 0);
            char selName[220] = {0};
            if (!selPtr || !sn_copy_cstr(ctx, selPtr, selName, sizeof(selName))) continue;
            if (!sn_str_matches_any(selName, keywords)) continue;

            char enc[128] = {0};
            ctx->calls++;
            uint64_t encPtr = r_dlsym_call(R_TIMEOUT, "method_getTypeEncoding", m, 0, 0, 0, 0, 0, 0, 0);
            if (encPtr) sn_copy_cstr(ctx, encPtr, enc, sizeof(enc));

            [out appendFormat:@"  [%s] (%s)\n", selName, enc[0] ? enc : "?"];
            shown++;
        }
        [out appendFormat:@"  (methods total=%u, scanned=%u, shown=%d)\n",
         count, scan, shown];
    }
    free(methods);
    r_free(list);
}

static void sn_dump_domain_root(SniffCtx *ctx,
                                const char *domainClassName,
                                NSMutableSet<NSNumber *> *visited,
                                NSMutableSet<NSString *> *dumpedClasses,
                                NSMutableString *out)
{
    uint64_t cls = r_class(domainClassName);
    if (!r_is_objc_ptr(cls)) {
        [out appendFormat:@"\n### Domain %s: NOT FOUND\n", domainClassName];
        return;
    }
    if (!r_responds(cls, "rootSettings")) {
        [out appendFormat:@"\n### Domain %s: does not respond to +rootSettings\n", domainClassName];
        return;
    }
    uint64_t selRoot = r_sel("rootSettings");
    if (!selRoot) return;
    ctx->calls++;
    uint64_t root = r_msg_main(cls, selRoot, 0, 0, 0, 0);
    if (!r_last_main_ok() || !sn_plausible_heap_obj(root)) {
        [out appendFormat:@"\n### Domain %s: rootSettings unavailable (0x%llx)\n",
         domainClassName, root];
        return;
    }
    char rootClsName[160] = {0};
    sn_obj_class_name(ctx, root, rootClsName, sizeof(rootClsName));
    [out appendFormat:@"\n### Domain %s -> %s (0x%llx)\n",
     domainClassName, rootClsName[0] ? rootClsName : "?", root];

    ctx->calls++;
    uint64_t rootCls = r_dlsym_call(R_TIMEOUT, "object_getClass", root, 0, 0, 0, 0, 0, 0, 0);
    if (r_last_call_ok() && r_is_objc_ptr(rootCls)) {
        sn_dump_class_ivars(ctx, rootCls, root, 1, visited, dumpedClasses, out, true);
    }
}

static void sn_scan_image_classes(SniffCtx *ctx,
                                  const char *anchorClassName,
                                  const char *label,
                                  const char *const *keywords,
                                  NSMutableString *out)
{
    uint64_t anchor = r_class(anchorClassName);
    if (!r_is_objc_ptr(anchor)) {
        [out appendFormat:@"\n### Image %s (%s): anchor class missing\n", label, anchorClassName];
        return;
    }
    ctx->calls++;
    uint64_t imgPtr = r_dlsym_call(R_TIMEOUT, "class_getImageName", anchor, 0, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !imgPtr) {
        [out appendFormat:@"\n### Image %s: class_getImageName failed\n", label];
        return;
    }
    char imgPath[256] = {0};
    sn_copy_cstr(ctx, imgPtr, imgPath, sizeof(imgPath));

    remote_write64(ctx->ptrBuf, 0);
    ctx->calls++;
    uint64_t list = r_dlsym_call(R_TIMEOUT, "objc_copyClassNamesForImage", imgPtr, ctx->ptrBuf, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !list) {
        [out appendFormat:@"\n### Image %s (%s): objc_copyClassNamesForImage failed\n", label, imgPath];
        return;
    }
    uint32_t count = 0;
    remote_read(ctx->ptrBuf, &count, sizeof(count));
    uint32_t scan = count > kMaxClassesPerImage ? kMaxClassesPerImage : count;
    [out appendFormat:@"\n### Image %s: %s (%u classes, scanning %u)\n", label, imgPath, count, scan];
    log_user("[SNIFF] Scanning %s (%u/%u classes)...\n", label, scan, count);

    uint64_t *ptrs = scan ? calloc(scan, sizeof(uint64_t)) : NULL;
    int matches = 0;
    if (ptrs && remote_read(list, ptrs, (uint64_t)scan * sizeof(uint64_t))) {
        for (uint32_t i = 0; i < scan; i++) {
            if (i > 0 && (i % 500) == 0) {
                log_user("[SNIFF]   %s %u/%u (matches=%d)\n", label, i, scan, matches);
            }
            if (!ptrs[i]) continue;
            char cname[220] = {0};
            if (!sn_copy_cstr(ctx, ptrs[i], cname, sizeof(cname))) continue;
            if (sn_str_matches_any(cname, keywords)) {
                [out appendFormat:@"  %s\n", cname];
                matches++;
            }
        }
    }
    free(ptrs);
    r_free(list);
    [out appendFormat:@"  (matched %d classes)\n", matches];
}

bool anim_sniffer_run_in_session(bool deepScan, NSString **outSummary)
{
    int pid = remote_call_current_pid();
    if (pid <= 0) {
        if (outSummary) *outSummary = @"No active SpringBoard RemoteCall session.";
        log_user("[SNIFF] No active SpringBoard session.\n");
        return false;
    }

    SniffCtx ctx = {0};
    ctx.deepScan = deepScan;
    ctx.scratch = r_dlsym_call(R_TIMEOUT, "malloc", kScratchSize, 0, 0, 0, 0, 0, 0, 0);
    ctx.ptrBuf = r_dlsym_call(R_TIMEOUT, "malloc", 16, 0, 0, 0, 0, 0, 0, 0);
    if (!ctx.scratch || !ctx.ptrBuf) {
        if (ctx.scratch) r_free(ctx.scratch);
        if (ctx.ptrBuf) r_free(ctx.ptrBuf);
        if (outSummary) *outSummary = @"Failed to allocate remote scratch buffer.";
        log_user("[SNIFF] Remote malloc failed.\n");
        return false;
    }

    NSMutableString *out = [NSMutableString stringWithCapacity:65536];
    NSMutableSet<NSNumber *> *visited = [NSMutableSet set];
    NSMutableSet<NSString *> *dumpedClasses = [NSMutableSet set];

    NSString *machine = sn_sysctl_str("hw.machine");
    NSString *build = sn_sysctl_str("kern.osversion");
    NSString *osVer = NSProcessInfo.processInfo.operatingSystemVersionString ?: @"?";
    [out appendString:@"=== Cyanide SpringBoard Animation Sniffer ===\n"];
    [out appendFormat:@"Device: %@ | OS: %@ | Build: %@ | SB pid: %d | Mode: %s\n",
     machine, osVer, build, pid, deepScan ? "deep" : "fast"];
    [out appendFormat:@"Timestamp: %@\n", [NSDate date]];

    log_user("[SNIFF] Starting %s read-only SpringBoard animation dump...\n",
             deepScan ? "deep" : "fast");

    // 1. Live PTSettings / Domain trees (the two key iOS 27 domains).
    static const char *const kDomains[] = {
        "SBHHomeScreenDomain",
        "SBAppSwitcherDomain",
        NULL,
    };
    [out appendString:@"\n## 1. LIVE DOMAIN / ROOT SETTINGS\n"];
    for (int i = 0; kDomains[i]; i++) {
        log_user("[SNIFF] Domain %s\n", kDomains[i]);
        sn_dump_domain_root(&ctx, kDomains[i], visited, dumpedClasses, out);
    }

    // 2. Inspect SBIconController -> iconManager settings accessors if present.
    [out appendString:@"\n## 2. LIVE SBIconController / SBHIconManager HOOKPOINTS\n"];
    uint64_t iconCtrlCls = r_class("SBIconController");
    if (r_is_objc_ptr(iconCtrlCls) && r_responds(iconCtrlCls, "sharedInstance")) {
        uint64_t ctrl = r_msg_main(iconCtrlCls, r_sel("sharedInstance"), 0, 0, 0, 0);
        if (r_last_main_ok() && sn_plausible_heap_obj(ctrl) && r_responds(ctrl, "iconManager")) {
            uint64_t mgr = r_msg_main(ctrl, r_sel("iconManager"), 0, 0, 0, 0);
            if (r_last_main_ok() && sn_plausible_heap_obj(mgr)) {
                char mgrClsName[160] = {0};
                sn_obj_class_name(&ctx, mgr, mgrClsName, sizeof(mgrClsName));
                [out appendFormat:@"SBIconController.sharedInstance.iconManager = %s (0x%llx)\n",
                 mgrClsName, mgr];
                const char *const kMgrSelectors[] = {
                    "rootSettings",
                    "iconAnimationSettings",
                    "appLaunchSettings",
                    "homeScreenSettings",
                    NULL,
                };
                for (int i = 0; kMgrSelectors[i]; i++) {
                    if (!r_responds(mgr, kMgrSelectors[i])) continue;
                    uint64_t sObj = r_msg_main(mgr, r_sel(kMgrSelectors[i]), 0, 0, 0, 0);
                    if (r_last_main_ok() && sn_plausible_heap_obj(sObj)) {
                        char sClsName[160] = {0};
                        sn_obj_class_name(&ctx, sObj, sClsName, sizeof(sClsName));
                        [out appendFormat:@"\n### iconManager.%s -> %s (0x%llx)\n",
                         kMgrSelectors[i], sClsName, sObj];
                        ctx.calls++;
                        uint64_t sCls = r_dlsym_call(R_TIMEOUT, "object_getClass", sObj, 0, 0, 0, 0, 0, 0, 0);
                        if (r_last_call_ok() && r_is_objc_ptr(sCls)) {
                            sn_dump_class_ivars(&ctx, sCls, sObj, 1,
                                                visited, dumpedClasses, out, true);
                        }
                    }
                }
            }
        }
    }

    // 3. Key animation / zoom / glass / switcher classes.
    static const char *const kMethodKeywords[] = {
        "zoom", "launch", "crossfade", "corner", "radius", "blur",
        "backdrop", "glass", "solarium", "morph", "alpha", "fade",
        "scale", "anim", "fluid", "spring", "material", "shadow",
        "wallpaper", "dimming", "transition", "damping", "response",
        "refract",
        NULL,
    };
    typedef struct {
        const char *name;
        bool scanMethodsInFast;
    } ClassEntry;
    static const ClassEntry kClasses[] = {
        { "SBHCrossfadeAppLaunchSettings",           true  },
        { "SBHCrossfadeAppSuspendSettings",          true  },
        { "SBHCrossfadeAcceleratedAppSuspendSettings", true },
        { "SBHCrossfadeAppTransitionSettings",       true  },
        { "SBHCenterAppLaunchSettings",              true  },
        { "SBHCenterAppZoomSettings",                true  },
        { "SBHIconAnimationRootSettings",            false },
        { "SBHScaleZoomSettings",                    false },
        { "SBHCenterZoomSettings",                   false },
        { "SBHCrossfadeZoomSettings",                false },
        { "SBFluidSwitcherAnimationSettings",        false },
        { "SBFFluidBehaviorSettings",                false },
        { "SBFullScreenToHomeIconZoomSwitcherModifier", true },
        { "SBHomeToFullScreenCenterZoomSwitcherModifier", true },
        { "SBFullScreenToHomeCenterZoomDownSwitcherModifier", true },
        { "SBViewMorphAnimator",                     true  },
        { "SBAppSwitcherPageView",                   true  },
        { "SBFluidSwitcherIconOverlayView",          true  },
        { "SBHMultiplexingWrapperGlassBackgroundView", true },
        { "SBApplicationBlurContentViewBackdropSettings", true },
        { "SBHomeScreenBackdropView",                true  },
        { "SBFWallpaperParallaxSettings",            true  },
        { NULL, false },
    };

    [out appendString:@"\n## 3. KEY CLASSES (SUPERCHAIN, IVARS, MATCHING METHODS)\n"];
    int foundClasses = 0;
    for (int i = 0; kClasses[i].name; i++) {
        const char *cname = kClasses[i].name;
        uint64_t cls = r_class(cname);
        if (!r_is_objc_ptr(cls)) {
            [out appendFormat:@"\n### %s: NOT FOUND\n", cname];
            continue;
        }
        foundClasses++;
        log_user("[SNIFF] Class %s\n", cname);
        [out appendFormat:@"\n### %s", cname];
        sn_dump_superchain(&ctx, cls, out);
        [out appendString:@"\n"];

        NSString *nsName = [NSString stringWithUTF8String:cname];
        if (![dumpedClasses containsObject:nsName]) {
            [out appendString:@"  Ivars:\n"];
            sn_dump_class_ivars(&ctx, cls, 0, 2, visited, dumpedClasses, out, false);
        } else {
            [out appendString:@"  Ivars: (already dumped live above)\n"];
        }
        if (deepScan || kClasses[i].scanMethodsInFast) {
            [out appendString:@"  Methods:\n"];
            sn_dump_matching_methods(&ctx, cls, kMethodKeywords, out);
        }
    }

    // 4. Optional deep scan of framework images for new iOS 27 classes.
    if (deepScan) {
        static const char *const kClassKeywords[] = {
            "Zoom", "Glass", "Solarium", "Morph", "Backdrop", "Corner",
            "Crossfade", "Fluid", "IconAnim", "LaunchAnim", "AppLaunch",
            "AppZoom", "Blur", "Transition", "SwitcherAnim", "FlyIn",
            "ScaleZoom", "CenterZoom", "Refract", "Wallpaper",
            NULL,
        };
        [out appendString:@"\n## 4. IMAGE CLASS SCAN\n"];
        sn_scan_image_classes(&ctx, "SBIconView", "SpringBoardHome", kClassKeywords, out);
        sn_scan_image_classes(&ctx, "SBIconController", "SpringBoard", kClassKeywords, out);
        sn_scan_image_classes(&ctx, "SBFFluidBehaviorSettings", "SpringBoardFoundation", kClassKeywords, out);
    }

    // 5. Cleanup scratch allocations in SpringBoard.
    r_free(ctx.scratch);
    r_free(ctx.ptrBuf);

    [out appendFormat:@"\n=== Done: foundClasses=%d calls=%llu errors=%llu bytes=%lu ===\n",
     foundClasses, (unsigned long long)ctx.calls, (unsigned long long)ctx.errors,
     (unsigned long)out.length];

    NSString *path = anim_sniffer_report_path();
    NSError *writeErr = nil;
    BOOL wrote = [out writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&writeErr];
    NSString *summary = wrote
        ? [NSString stringWithFormat:@"Saved %lu bytes (%d classes, %llu calls, %llu errs) to Documents/sb_anim_sniff.txt",
           (unsigned long)out.length, foundClasses,
           (unsigned long long)ctx.calls, (unsigned long long)ctx.errors]
        : [NSString stringWithFormat:@"Write failed: %@", writeErr.localizedDescription ?: @"unknown"];
    log_user("[SNIFF] %s\n", summary.UTF8String);
    if (outSummary) *outSummary = summary;
    return wrote;
}
