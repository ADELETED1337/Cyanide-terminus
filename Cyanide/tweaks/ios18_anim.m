//
//  ios18_anim.m
//  Cyanide
//
//  RAM-only SpringBoard app open/close animation tweaker backed by exact
//  binary diffs between iOS 18.5 (22F76) and iOS 27.0.1 (24A446).
//

#import "ios18_anim.h"
#import "remote_objc.h"
#import "../TaskRop/RemoteCall.h"
#import "../LogTextView.h"

#import <math.h>
#import <stdint.h>
#import <stdbool.h>
#import <stdlib.h>
#import <string.h>
#import <sys/sysctl.h>

static const size_t kI18ScratchSize = 256;

void ios18_anim_preset_ios18(IOS18AnimConfig *out)
{
    if (!out) return;
    // Kill iOS 27 Genie mesh warp, pill corners (min(w,h)*0.5), and glass highlight.
    out->disableGenieEffect          = true;
    out->disableGeniePillCorners     = true;
    out->disableGlassHighlight       = true;
    out->disableRoundCornersSwipeUp  = true;
    out->disableMorphWithZoom        = false; // _morphWithZoom is YES in 18.5 too

    // Exact iOS 18.5 (22F76) values that changed in iOS 27.0.1 (24A446):
    out->wallpaperScaleInApp         = 1.20;
    out->homeScreenOpacityDamping    = 0.601;
    out->homeScreenOpacityResponse   = 0.444;
    out->genieCenterRowDamping       = 1.100; // matches homeGestureCenterRowZoomUpSettings
    out->genieCenterRowResponse      = 0.300;
    out->genieEdgeRowDamping         = 1.100; // matches homeGestureEdgeRowZoomUpSettings
    out->genieEdgeRowResponse        = 0.340;
    out->genieCornerToAppDelay       = 0.000;
    out->genieCornerToHomeDelay      = 0.000;

    // Verified IDENTICAL between iOS 18.5 and iOS 27.0.1 (kept tunable):
    out->wallpaperScaleResponse      = 0.750;
    out->wallpaperScaleDamping       = 1.300;
    out->backdropBlurResponse        = 0.574;
    out->backdropBlurDamping         = 0.776;
    out->homeScreenBlurInApp         = 1.000;
    out->centerZoomInitialBlur       = 44.0;
    out->appToSwitcherCornerResponse = 0.531;
    out->iconFadeInResponse          = 0.500;
}

void ios18_anim_preset_stock(IOS18AnimConfig *out)
{
    if (!out) return;
    out->disableGenieEffect          = false;
    out->disableGeniePillCorners     = false;
    out->disableGlassHighlight       = false;
    out->disableRoundCornersSwipeUp  = false;
    out->disableMorphWithZoom        = false;

    out->wallpaperScaleInApp         = 1.00;
    out->homeScreenOpacityDamping    = 1.000;
    out->homeScreenOpacityResponse   = 0.230;
    out->genieCenterRowDamping       = 1.000;
    out->genieCenterRowResponse      = 0.240;
    out->genieEdgeRowDamping         = 1.000;
    out->genieEdgeRowResponse        = 0.240;
    out->genieCornerToAppDelay       = 0.060;
    out->genieCornerToHomeDelay      = 0.120;

    out->wallpaperScaleResponse      = 0.750;
    out->wallpaperScaleDamping       = 1.300;
    out->backdropBlurResponse        = 0.574;
    out->backdropBlurDamping         = 0.776;
    out->homeScreenBlurInApp         = 1.000;
    out->centerZoomInitialBlur       = 44.0;
    out->appToSwitcherCornerResponse = 0.531;
    out->iconFadeInResponse          = 0.500;
}

NSString *ios18_anim_journal_path(void)
{
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    return [docs stringByAppendingPathComponent:@"ios18_anim_orig.plist"];
}

static NSString *i18_boot_uuid(void)
{
    char buf[128] = {0};
    size_t sz = sizeof(buf) - 1;
    if (sysctlbyname("kern.bootsessionuuid", buf, &sz, NULL, 0) != 0 || sz == 0) {
        return @"unknown-boot";
    }
    buf[sizeof(buf) - 1] = '\0';
    return [NSString stringWithUTF8String:buf] ?: @"unknown-boot";
}

static uint64_t i18_untag(uint64_t ptr)
{
    return ptr & 0xF0FFFFFFFFFFFFFFULL;
}

static bool i18_plausible_heap_obj(uint64_t ptr)
{
    uint64_t untagged = i18_untag(ptr);
    if (untagged < 0x100000000ULL) return false;
    if ((untagged & 0xFFFF000000000000ULL) != 0) return false;
    if ((untagged & 0x7ULL) != 0) return false;
    return true;
}

static double i18_clamp(double v, double lo, double hi, double fallback)
{
    if (!isfinite(v)) return fallback;
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static NSString *i18_hex(uint64_t v)
{
    return [NSString stringWithFormat:@"0x%llx", (unsigned long long)v];
}

static uint64_t i18_unhex(id val)
{
    if (![val isKindOfClass:NSString.class]) return 0;
    const char *s = [(NSString *)val UTF8String];
    if (!s || !s[0]) return 0;
    return (uint64_t)strtoull(s, NULL, 0);
}

static uint64_t i18_double_bits(double v)
{
    uint64_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    return bits;
}

static double i18_bits_double(uint64_t bits)
{
    double v = 0.0;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

typedef struct {
    uint64_t scratch;
    int written;
    int unchanged;
    int failed;
    int restored;
    int skipped;
} I18Ctx;

static bool i18_copy_remote_cstr(I18Ctx *ctx, uint64_t remoteStr, char *out, size_t outCap)
{
    if (!out || outCap == 0) return false;
    out[0] = '\0';
    if (!remoteStr || !ctx->scratch) return false;
    size_t copyLen = outCap < kI18ScratchSize ? outCap : kI18ScratchSize;
    r_dlsym_call(R_TIMEOUT, "strlcpy", ctx->scratch, remoteStr, copyLen, 0, 0, 0, 0, 0);
    if (!r_last_call_ok()) return false;
    return remote_read_string(ctx->scratch, out, copyLen);
}

static bool i18_write_local_cstr(I18Ctx *ctx, const char *s)
{
    if (!s || !ctx->scratch) return false;
    size_t len = strlen(s);
    if (len + 1 > kI18ScratchSize) return false;
    return remote_write(ctx->scratch, s, (uint64_t)(len + 1));
}

static uint64_t i18_obj_class(uint64_t obj)
{
    if (!i18_plausible_heap_obj(obj)) return 0;
    uint64_t cls = r_dlsym_call(R_TIMEOUT, "object_getClass", obj, 0, 0, 0, 0, 0, 0, 0);
    return (r_last_call_ok() && r_is_objc_ptr(cls)) ? cls : 0;
}

static bool i18_isa_matches(uint64_t obj, uint64_t expectedCls)
{
    if (!expectedCls) return false;
    uint64_t got = i18_obj_class(obj);
    if (!got) return false;
    return i18_untag(got) == i18_untag(expectedCls);
}

static bool i18_find_ivar(I18Ctx *ctx,
                          uint64_t obj,
                          const char *ivarName,
                          uint64_t *outCls,
                          uint64_t *outOffset,
                          char *outTypeFirst)
{
    if (outCls) *outCls = 0;
    if (outOffset) *outOffset = 0;
    if (outTypeFirst) *outTypeFirst = '\0';
    if (!i18_plausible_heap_obj(obj) || !ivarName || !ivarName[0]) return false;

    uint64_t objCls = i18_obj_class(obj);
    if (!objCls) return false;
    if (!i18_write_local_cstr(ctx, ivarName)) return false;

    uint64_t curCls = objCls;
    for (int depth = 0; curCls && depth < 8; depth++) {
        uint64_t iv = r_dlsym_call(R_TIMEOUT, "class_getInstanceVariable",
                                   curCls, ctx->scratch, 0, 0, 0, 0, 0, 0);
        if (r_last_call_ok() && iv) {
            uint64_t off = r_dlsym_call(R_TIMEOUT, "ivar_getOffset",
                                        iv, 0, 0, 0, 0, 0, 0, 0);
            bool offOK = r_last_call_ok() && off > 0 && off < 0x10000;
            uint64_t typePtr = r_dlsym_call(R_TIMEOUT, "ivar_getTypeEncoding",
                                            iv, 0, 0, 0, 0, 0, 0, 0);
            char typeBuf[64] = {0};
            if (offOK && typePtr && i18_copy_remote_cstr(ctx, typePtr, typeBuf, sizeof(typeBuf)) && typeBuf[0]) {
                if (outCls) *outCls = objCls;
                if (outOffset) *outOffset = off;
                if (outTypeFirst) *outTypeFirst = typeBuf[0];
                return true;
            }
            return false;
        }
        uint64_t sup = r_dlsym_call(R_TIMEOUT, "class_getSuperclass",
                                    curCls, 0, 0, 0, 0, 0, 0, 0);
        if (!r_last_call_ok() || !r_is_objc_ptr(sup)) break;
        curCls = sup;
    }
    return false;
}

static uint64_t i18_read_child_obj(I18Ctx *ctx, uint64_t parent, const char *ivarName)
{
    uint64_t cls = 0, off = 0;
    char t = '\0';
    if (!i18_find_ivar(ctx, parent, ivarName, &cls, &off, &t) || t != '@') {
        log_user("[I18ANIM] SKIP child %s (not found or wrong type '%c')\n", ivarName, t ? t : '?');
        return 0;
    }
    uint64_t child = 0;
    if (!remote_read(parent + off, &child, sizeof(child)) || !i18_plausible_heap_obj(child)) {
        log_user("[I18ANIM] SKIP child %s (invalid ptr 0x%llx)\n",
                 ivarName, (unsigned long long)child);
        return 0;
    }
    return child;
}

static uint64_t i18_domain_root(const char *domainClassName)
{
    uint64_t cls = r_class(domainClassName);
    if (!r_is_objc_ptr(cls) || !r_responds(cls, "rootSettings")) {
        log_user("[I18ANIM] Domain %s unavailable\n", domainClassName);
        return 0;
    }
    uint64_t sel = r_sel("rootSettings");
    if (!sel) return 0;
    uint64_t root = r_msg_main(cls, sel, 0, 0, 0, 0);
    if (!r_last_main_ok() || !i18_plausible_heap_obj(root)) {
        log_user("[I18ANIM] Domain %s rootSettings failed (0x%llx)\n",
                 domainClassName, (unsigned long long)root);
        return 0;
    }
    return root;
}

static NSMutableDictionary *i18_load_journal(int pid, NSString *bootUUID)
{
    NSString *path = ios18_anim_journal_path();
    NSDictionary *raw = [NSDictionary dictionaryWithContentsOfFile:path];
    if ([raw isKindOfClass:NSDictionary.class] &&
        [raw[@"sb_pid"] intValue] == pid &&
        [raw[@"boot_uuid"] isKindOfClass:NSString.class] &&
        [(NSString *)raw[@"boot_uuid"] isEqualToString:bootUUID]) {
        NSMutableDictionary *j = [raw mutableCopy];
        if (![j[@"doubles"] isKindOfClass:NSMutableDictionary.class]) {
            j[@"doubles"] = [raw[@"doubles"] isKindOfClass:NSDictionary.class]
                ? [raw[@"doubles"] mutableCopy] : [NSMutableDictionary dictionary];
        }
        if (![j[@"bools"] isKindOfClass:NSMutableDictionary.class]) {
            j[@"bools"] = [raw[@"bools"] isKindOfClass:NSDictionary.class]
                ? [raw[@"bools"] mutableCopy] : [NSMutableDictionary dictionary];
        }
        if (![j[@"methods"] isKindOfClass:NSMutableDictionary.class]) {
            j[@"methods"] = [raw[@"methods"] isKindOfClass:NSDictionary.class]
                ? [raw[@"methods"] mutableCopy] : [NSMutableDictionary dictionary];
        }
        return j;
    }
    return [@{
        @"sb_pid": @(pid),
        @"boot_uuid": bootUUID,
        @"doubles": [NSMutableDictionary dictionary],
        @"bools": [NSMutableDictionary dictionary],
        @"methods": [NSMutableDictionary dictionary],
    } mutableCopy];
}

static bool i18_save_journal(NSDictionary *journal)
{
    NSString *path = ios18_anim_journal_path();
    NSError *err = nil;
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:journal
                                                              format:NSPropertyListBinaryFormat_v1_0
                                                             options:0
                                                               error:&err];
    if (!data) {
        log_user("[I18ANIM] WARN journal serialize failed: %s\n",
                 err.localizedDescription.UTF8String ?: "unknown");
        return false;
    }
    BOOL ok = [data writeToFile:path atomically:YES];
    if (!ok) log_user("[I18ANIM] WARN journal write failed\n");
    return ok;
}

static void i18_set_double(I18Ctx *ctx,
                           NSMutableDictionary *journal,
                           const char *key,
                           uint64_t obj,
                           const char *ivarName,
                           double newVal)
{
    if (!obj || !isfinite(newVal)) {
        ctx->failed++;
        return;
    }
    uint64_t cls = 0, off = 0;
    char t = '\0';
    if (!i18_find_ivar(ctx, obj, ivarName, &cls, &off, &t) || t != 'd') {
        log_user("[I18ANIM] SKIP %s (ivar %s type '%c')\n", key, ivarName, t ? t : '?');
        ctx->failed++;
        return;
    }
    uint64_t addr = obj + off;
    uint64_t curBits = 0;
    if (!remote_read(addr, &curBits, sizeof(curBits))) {
        log_user("[I18ANIM] FAIL read %s @ 0x%llx\n", key, (unsigned long long)addr);
        ctx->failed++;
        return;
    }
    uint64_t newBits = i18_double_bits(newVal);
    NSMutableDictionary *entries = journal[@"doubles"];
    NSString *nsKey = [NSString stringWithUTF8String:key];
    NSDictionary *existing = entries[nsKey];
    uint64_t origBits = existing ? i18_unhex(existing[@"origHex"]) : curBits;
    if (!existing) {
        entries[nsKey] = [@{
            @"addr": i18_hex(addr),
            @"obj": i18_hex(obj),
            @"cls": i18_hex(cls),
            @"origHex": i18_hex(origBits),
            @"patchedHex": i18_hex(curBits),
        } mutableCopy];
    }

    if (curBits == newBits) {
        NSMutableDictionary *m = [entries[nsKey] mutableCopy];
        m[@"patchedHex"] = i18_hex(newBits);
        entries[nsKey] = m;
        log_user("[I18ANIM] OK   %s = %.4f (already set)\n", key, newVal);
        ctx->unchanged++;
        return;
    }

    if (!remote_write(addr, &newBits, sizeof(newBits))) {
        log_user("[I18ANIM] FAIL write %s @ 0x%llx\n", key, (unsigned long long)addr);
        ctx->failed++;
        return;
    }
    uint64_t verifyBits = 0;
    if (!remote_read(addr, &verifyBits, sizeof(verifyBits)) || verifyBits != newBits) {
        log_user("[I18ANIM] FAIL verify %s (wrote %.4f, read %.4f)\n",
                 key, newVal, i18_bits_double(verifyBits));
        ctx->failed++;
        return;
    }

    NSMutableDictionary *m = [entries[nsKey] mutableCopy];
    m[@"addr"] = i18_hex(addr);
    m[@"obj"] = i18_hex(obj);
    m[@"cls"] = i18_hex(cls);
    m[@"patchedHex"] = i18_hex(newBits);
    entries[nsKey] = m;

    log_user("[I18ANIM] SET  %s: %.4f -> %.4f (orig %.4f)\n",
             key, i18_bits_double(curBits), newVal, i18_bits_double(origBits));
    ctx->written++;
}

static void i18_set_bool(I18Ctx *ctx,
                         NSMutableDictionary *journal,
                         const char *key,
                         uint64_t obj,
                         const char *ivarName,
                         bool newVal)
{
    if (!obj) {
        ctx->failed++;
        return;
    }
    uint64_t cls = 0, off = 0;
    char t = '\0';
    if (!i18_find_ivar(ctx, obj, ivarName, &cls, &off, &t) || (t != 'B' && t != 'c')) {
        log_user("[I18ANIM] SKIP %s (ivar %s type '%c')\n", key, ivarName, t ? t : '?');
        ctx->failed++;
        return;
    }
    uint64_t addr = obj + off;
    uint8_t cur = 0;
    if (!remote_read(addr, &cur, 1)) {
        log_user("[I18ANIM] FAIL read %s @ 0x%llx\n", key, (unsigned long long)addr);
        ctx->failed++;
        return;
    }
    uint8_t desired = newVal ? 1 : 0;
    NSMutableDictionary *entries = journal[@"bools"];
    NSString *nsKey = [NSString stringWithUTF8String:key];
    NSDictionary *existing = entries[nsKey];
    uint8_t orig = existing ? ([existing[@"orig"] boolValue] ? 1 : 0) : (cur ? 1 : 0);
    if (!existing) {
        entries[nsKey] = [@{
            @"addr": i18_hex(addr),
            @"obj": i18_hex(obj),
            @"cls": i18_hex(cls),
            @"orig": @(orig != 0),
            @"patched": @(cur != 0),
        } mutableCopy];
    }

    if (cur == desired) {
        NSMutableDictionary *m = [entries[nsKey] mutableCopy];
        m[@"patched"] = @(desired != 0);
        entries[nsKey] = m;
        log_user("[I18ANIM] OK   %s = %s (already set)\n", key, desired ? "YES" : "NO");
        ctx->unchanged++;
        return;
    }

    if (!remote_write(addr, &desired, 1)) {
        log_user("[I18ANIM] FAIL write %s @ 0x%llx\n", key, (unsigned long long)addr);
        ctx->failed++;
        return;
    }
    uint8_t verify = 0;
    if (!remote_read(addr, &verify, 1) || verify != desired) {
        log_user("[I18ANIM] FAIL verify %s (wrote %u, read %u)\n", key, desired, verify);
        ctx->failed++;
        return;
    }

    NSMutableDictionary *m = [entries[nsKey] mutableCopy];
    m[@"addr"] = i18_hex(addr);
    m[@"obj"] = i18_hex(obj);
    m[@"cls"] = i18_hex(cls);
    m[@"patched"] = @(desired != 0);
    entries[nsKey] = m;

    log_user("[I18ANIM] SET  %s: %s -> %s (orig %s)\n",
             key, cur ? "YES" : "NO", desired ? "YES" : "NO", orig ? "YES" : "NO");
    ctx->written++;
}

static uint64_t i18_method_imp(const char *className, const char *selName)
{
    uint64_t cls = r_class(className);
    uint64_t sel = r_sel(selName);
    if (!r_is_objc_ptr(cls) || !sel) return 0;
    uint64_t m = r_dlsym_call(R_TIMEOUT, "class_getInstanceMethod",
                              cls, sel, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !m) return 0;
    uint64_t imp = r_dlsym_call(R_TIMEOUT, "method_getImplementation",
                                m, 0, 0, 0, 0, 0, 0, 0);
    return (r_last_call_ok() && imp) ? imp : 0;
}

static void i18_swap_method_imp(I18Ctx *ctx,
                                NSMutableDictionary *journal,
                                const char *className,
                                const char *selName,
                                uint64_t targetIMP,
                                bool enableHook,
                                const char *desc)
{
    NSString *nsKey = [NSString stringWithFormat:@"%s.%s", className, selName];
    NSMutableDictionary *methods = journal[@"methods"];
    NSDictionary *existing = methods[nsKey];

    uint64_t cls = r_class(className);
    uint64_t sel = r_sel(selName);
    if (!r_is_objc_ptr(cls) || !sel) {
        log_user("[I18ANIM] SKIP hook %s (class/sel missing)\n", nsKey.UTF8String);
        ctx->failed++;
        return;
    }
    uint64_t method = r_dlsym_call(R_TIMEOUT, "class_getInstanceMethod",
                                   cls, sel, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !method) {
        log_user("[I18ANIM] SKIP hook %s (method missing)\n", nsKey.UTF8String);
        ctx->failed++;
        return;
    }
    uint64_t curIMP = r_dlsym_call(R_TIMEOUT, "method_getImplementation",
                                   method, 0, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !curIMP) {
        log_user("[I18ANIM] SKIP hook %s (curIMP missing)\n", nsKey.UTF8String);
        ctx->failed++;
        return;
    }

    if (!enableHook) {
        if (!existing) {
            ctx->unchanged++;
            log_user("[I18ANIM] OK   hook %s (stock)\n", nsKey.UTF8String);
            return;
        }
        uint64_t origIMP = i18_unhex(existing[@"origIMP"]);
        uint64_t patchedIMP = i18_unhex(existing[@"patchedIMP"]);
        if (origIMP && curIMP == patchedIMP) {
            r_dlsym_call(R_TIMEOUT, "method_setImplementation",
                         method, origIMP, 0, 0, 0, 0, 0, 0);
            if (!r_last_call_ok()) {
                log_user("[I18ANIM] FAIL restore hook %s\n", nsKey.UTF8String);
                ctx->failed++;
                return;
            }
            [methods removeObjectForKey:nsKey];
            log_user("[I18ANIM] REST hook %s -> origIMP 0x%llx\n",
                     nsKey.UTF8String, (unsigned long long)origIMP);
            ctx->written++;
        } else {
            ctx->unchanged++;
            log_user("[I18ANIM] OK   hook %s (already stock/changed)\n", nsKey.UTF8String);
        }
        return;
    }

    if (!targetIMP) {
        log_user("[I18ANIM] SKIP hook %s (target IMP unavailable)\n", nsKey.UTF8String);
        ctx->failed++;
        return;
    }
    if (curIMP == targetIMP) {
        log_user("[I18ANIM] OK   hook %s -> %s (already hooked)\n", nsKey.UTF8String, desc);
        ctx->unchanged++;
        return;
    }

    uint64_t oldIMP = r_dlsym_call(R_TIMEOUT, "method_setImplementation",
                                   method, targetIMP, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !oldIMP) {
        log_user("[I18ANIM] FAIL hook %s\n", nsKey.UTF8String);
        ctx->failed++;
        return;
    }
    uint64_t origIMP = existing ? i18_unhex(existing[@"origIMP"]) : oldIMP;
    if (!origIMP) origIMP = oldIMP;
    methods[nsKey] = @{
        @"class": [NSString stringWithUTF8String:className],
        @"selector": [NSString stringWithUTF8String:selName],
        @"origIMP": i18_hex(origIMP),
        @"patchedIMP": i18_hex(targetIMP),
    };
    log_user("[I18ANIM] HOOK %s -> %s (origIMP 0x%llx)\n",
             nsKey.UTF8String, desc, (unsigned long long)origIMP);
    ctx->written++;
}

static uint64_t i18_super_method_imp(const char *className, const char *selName)
{
    uint64_t cls = r_class(className);
    uint64_t sel = r_sel(selName);
    if (!r_is_objc_ptr(cls) || !sel) return 0;
    uint64_t sup = r_dlsym_call(R_TIMEOUT, "class_getSuperclass",
                                cls, 0, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !r_is_objc_ptr(sup)) return 0;
    uint64_t m = r_dlsym_call(R_TIMEOUT, "class_getInstanceMethod",
                              sup, sel, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || !m) return 0;
    uint64_t imp = r_dlsym_call(R_TIMEOUT, "method_getImplementation",
                                m, 0, 0, 0, 0, 0, 0, 0);
    return (r_last_call_ok() && imp) ? imp : 0;
}

bool ios18_anim_apply_in_session(const IOS18AnimConfig *cfg, NSString **outSummary)
{
    if (!cfg) {
        if (outSummary) *outSummary = @"Invalid config.";
        return false;
    }
    int pid = remote_call_current_pid();
    if (pid <= 0) {
        if (outSummary) *outSummary = @"No active SpringBoard RemoteCall session.";
        log_user("[I18ANIM] No active SpringBoard session.\n");
        return false;
    }

    IOS18AnimConfig safe = *cfg;
    IOS18AnimConfig def;
    ios18_anim_preset_ios18(&def);
    safe.wallpaperScaleInApp         = i18_clamp(safe.wallpaperScaleInApp,         1.00, 1.35, def.wallpaperScaleInApp);
    safe.homeScreenOpacityDamping    = i18_clamp(safe.homeScreenOpacityDamping,    0.30, 2.00, def.homeScreenOpacityDamping);
    safe.homeScreenOpacityResponse   = i18_clamp(safe.homeScreenOpacityResponse,   0.05, 1.50, def.homeScreenOpacityResponse);
    safe.genieCenterRowDamping       = i18_clamp(safe.genieCenterRowDamping,       0.30, 2.00, def.genieCenterRowDamping);
    safe.genieCenterRowResponse      = i18_clamp(safe.genieCenterRowResponse,      0.05, 1.00, def.genieCenterRowResponse);
    safe.genieEdgeRowDamping         = i18_clamp(safe.genieEdgeRowDamping,         0.30, 2.00, def.genieEdgeRowDamping);
    safe.genieEdgeRowResponse        = i18_clamp(safe.genieEdgeRowResponse,        0.05, 1.00, def.genieEdgeRowResponse);
    safe.genieCornerToAppDelay       = i18_clamp(safe.genieCornerToAppDelay,       0.00, 0.50, def.genieCornerToAppDelay);
    safe.genieCornerToHomeDelay      = i18_clamp(safe.genieCornerToHomeDelay,      0.00, 0.50, def.genieCornerToHomeDelay);
    safe.wallpaperScaleResponse      = i18_clamp(safe.wallpaperScaleResponse,      0.05, 1.50, def.wallpaperScaleResponse);
    safe.wallpaperScaleDamping       = i18_clamp(safe.wallpaperScaleDamping,       0.30, 2.00, def.wallpaperScaleDamping);
    safe.backdropBlurResponse        = i18_clamp(safe.backdropBlurResponse,        0.05, 1.50, def.backdropBlurResponse);
    safe.backdropBlurDamping         = i18_clamp(safe.backdropBlurDamping,         0.30, 2.00, def.backdropBlurDamping);
    safe.homeScreenBlurInApp         = i18_clamp(safe.homeScreenBlurInApp,         0.00, 1.50, def.homeScreenBlurInApp);
    safe.centerZoomInitialBlur       = i18_clamp(safe.centerZoomInitialBlur,       0.0,  80.0, def.centerZoomInitialBlur);
    safe.appToSwitcherCornerResponse = i18_clamp(safe.appToSwitcherCornerResponse, 0.05, 1.20, def.appToSwitcherCornerResponse);
    safe.iconFadeInResponse          = i18_clamp(safe.iconFadeInResponse,          0.05, 1.20, def.iconFadeInResponse);

    I18Ctx ctx = {0};
    ctx.scratch = r_dlsym_call(R_TIMEOUT, "malloc", kI18ScratchSize, 0, 0, 0, 0, 0, 0, 0);
    if (!ctx.scratch) {
        if (outSummary) *outSummary = @"Remote malloc failed.";
        log_user("[I18ANIM] Remote malloc failed.\n");
        return false;
    }

    NSString *bootUUID = i18_boot_uuid();
    NSMutableDictionary *journal = i18_load_journal(pid, bootUUID);
    log_user("[I18ANIM] Applying iOS 18.5-backed animations v2 (SB pid=%d)...\n", pid);

    // 1. SBAppSwitcherDomain -> SBAppSwitcherSettings -> SBFluidSwitcherAnimationSettings
    uint64_t switcherRoot = i18_domain_root("SBAppSwitcherDomain");
    if (switcherRoot) {
        i18_set_bool(&ctx, journal, "switcher.shouldRoundCornersDuringSwipeUp",
                     switcherRoot, "_shouldRoundCornersDuringSwipeUp",
                     !safe.disableRoundCornersSwipeUp);

        uint64_t anim = i18_read_child_obj(&ctx, switcherRoot, "_animationSettings");
        if (anim) {
            i18_set_double(&ctx, journal, "anim.wallpaperScaleInApp",
                           anim, "_wallpaperScaleInApplication", safe.wallpaperScaleInApp);
            i18_set_double(&ctx, journal, "anim.homeScreenBlurInApp",
                           anim, "_homeScreenBlurInApplication", safe.homeScreenBlurInApp);
            i18_set_double(&ctx, journal, "anim.centerZoomInitialBlur",
                           anim, "_homeScreenCenterZoomInitialBlur", safe.centerZoomInitialBlur);
            i18_set_double(&ctx, journal, "anim.genieCornerToAppDelay",
                           anim, "_genieCornerRadiusToAppResetDelay", safe.genieCornerToAppDelay);
            i18_set_double(&ctx, journal, "anim.genieCornerToHomeDelay",
                           anim, "_genieCornerRadiusToHomeResetDelay", safe.genieCornerToHomeDelay);

            uint64_t hsOpacity = i18_read_child_obj(&ctx, anim, "_homeScreenOpacitySettings");
            if (hsOpacity) {
                i18_set_double(&ctx, journal, "homeOpacity.dampingRatio",
                               hsOpacity, "_dampingRatio", safe.homeScreenOpacityDamping);
                i18_set_double(&ctx, journal, "homeOpacity.response",
                               hsOpacity, "_response", safe.homeScreenOpacityResponse);
            } else {
                ctx.failed += 2;
            }

            uint64_t genieCenter = i18_read_child_obj(&ctx, anim, "_genieFullScreenCenterRowZoomUpSettings");
            if (genieCenter) {
                i18_set_double(&ctx, journal, "genieCenter.dampingRatio",
                               genieCenter, "_dampingRatio", safe.genieCenterRowDamping);
                i18_set_double(&ctx, journal, "genieCenter.response",
                               genieCenter, "_response", safe.genieCenterRowResponse);
            } else {
                ctx.failed += 2;
            }

            uint64_t genieEdge = i18_read_child_obj(&ctx, anim, "_genieFullScreenEdgeRowZoomUpSettings");
            if (genieEdge) {
                i18_set_double(&ctx, journal, "genieEdge.dampingRatio",
                               genieEdge, "_dampingRatio", safe.genieEdgeRowDamping);
                i18_set_double(&ctx, journal, "genieEdge.response",
                               genieEdge, "_response", safe.genieEdgeRowResponse);
            } else {
                ctx.failed += 2;
            }

            uint64_t wpScale = i18_read_child_obj(&ctx, anim, "_wallpaperScaleSettings");
            if (wpScale) {
                i18_set_double(&ctx, journal, "wpScale.response",
                               wpScale, "_response", safe.wallpaperScaleResponse);
                i18_set_double(&ctx, journal, "wpScale.dampingRatio",
                               wpScale, "_dampingRatio", safe.wallpaperScaleDamping);
            } else {
                ctx.failed += 2;
            }

            uint64_t blur = i18_read_child_obj(&ctx, anim, "_backdropBlurSettings");
            if (blur) {
                i18_set_double(&ctx, journal, "backdropBlur.response",
                               blur, "_response", safe.backdropBlurResponse);
                i18_set_double(&ctx, journal, "backdropBlur.dampingRatio",
                               blur, "_dampingRatio", safe.backdropBlurDamping);
            } else {
                ctx.failed += 2;
            }

            uint64_t cornerSw = i18_read_child_obj(&ctx, anim, "_appToSwitcherCornerRadiusSettings");
            if (cornerSw) {
                i18_set_double(&ctx, journal, "appToSwitcherCorner.response",
                               cornerSw, "_response", safe.appToSwitcherCornerResponse);
            } else {
                ctx.failed++;
            }

            uint64_t iconFade = i18_read_child_obj(&ctx, anim, "_iconFadeInSettings");
            if (iconFade) {
                i18_set_double(&ctx, journal, "iconFadeIn.response",
                               iconFade, "_response", safe.iconFadeInResponse);
            } else {
                ctx.failed++;
            }
        } else {
            ctx.failed += 17;
        }
    } else {
        ctx.failed += 18;
    }

    // 2. SBHHomeScreenDomain -> SBHIconAnimationRootSettings -> SBHCrossfadeAcceleratedAppSuspendSettings
    uint64_t homeRoot = i18_domain_root("SBHHomeScreenDomain");
    if (homeRoot) {
        uint64_t iconAnim = i18_read_child_obj(&ctx, homeRoot, "_iconAnimationSettings");
        if (iconAnim) {
            uint64_t accelSuspend = i18_read_child_obj(&ctx, iconAnim, "_crossfadeAcceleratedSuspendSettings");
            if (accelSuspend) {
                i18_set_bool(&ctx, journal, "home.accelSuspend.morphWithZoom",
                             accelSuspend, "_morphWithZoom", !safe.disableMorphWithZoom);
            } else {
                ctx.failed++;
            }
        } else {
            ctx.failed++;
        }
    } else {
        ctx.failed++;
    }

    // 3. Objective-C method hooks to disable iOS 27 Genie warp, pill corners, and glass highlight.
    uint64_t falseIMP = i18_method_imp("NSObject", "isProxy");
    uint64_t nilIMP   = i18_method_imp("NSObject", "forwardingTargetForSelector:");
    uint64_t superCornerIMP = i18_super_method_imp("SBFullScreenToHomeIconZoomSwitcherModifier",
                                                   "cornerRadiiForIndex:");

    i18_swap_method_imp(&ctx, journal,
                        "SBFullScreenToHomeIconZoomSwitcherModifier",
                        "genieAttributesForAppLayout:",
                        nilIMP, safe.disableGenieEffect, "nil");
    i18_swap_method_imp(&ctx, journal,
                        "SBSwitcherGenieAttributes",
                        "active",
                        falseIMP, safe.disableGenieEffect, "NO");
    i18_swap_method_imp(&ctx, journal,
                        "SBFullScreenToHomeIconZoomSwitcherModifier",
                        "supportsGlassHighlight",
                        falseIMP, safe.disableGlassHighlight, "NO");
    i18_swap_method_imp(&ctx, journal,
                        "SBFullScreenToHomeIconZoomSwitcherModifier",
                        "cornerRadiiForIndex:",
                        superCornerIMP, safe.disableGeniePillCorners, "super");

    i18_save_journal(journal);
    r_free(ctx.scratch);

    BOOL ok = (ctx.written > 0 || ctx.unchanged > 0) && (ctx.failed == 0);
    NSString *summary = [NSString stringWithFormat:
        @"Applied v2: %d written, %d already set, %d skipped/failed. Test opening/closing apps now (RAM-only).",
        ctx.written, ctx.unchanged, ctx.failed];
    log_user("[I18ANIM] %s\n", summary.UTF8String);
    if (outSummary) *outSummary = summary;
    return ok;
}

bool ios18_anim_restore_stock_in_session(NSString **outSummary)
{
    int pid = remote_call_current_pid();
    if (pid <= 0) {
        if (outSummary) *outSummary = @"No active SpringBoard RemoteCall session.";
        log_user("[I18ANIM] No active SpringBoard session.\n");
        return false;
    }

    NSString *path = ios18_anim_journal_path();
    NSString *bootUUID = i18_boot_uuid();
    NSDictionary *raw = [NSDictionary dictionaryWithContentsOfFile:path];
    if (![raw isKindOfClass:NSDictionary.class] ||
        [raw[@"sb_pid"] intValue] != pid ||
        ![raw[@"boot_uuid"] isKindOfClass:NSString.class] ||
        ![(NSString *)raw[@"boot_uuid"] isEqualToString:bootUUID]) {
        NSString *msg = @"No saved originals for this SpringBoard session (already stock or resprung).";
        log_user("[I18ANIM] %s\n", msg.UTF8String);
        if (outSummary) *outSummary = msg;
        return true;
    }

    I18Ctx ctx = {0};
    log_user("[I18ANIM] Restoring stock animations (SB pid=%d)...\n", pid);

    NSDictionary *doubles = [raw[@"doubles"] isKindOfClass:NSDictionary.class] ? raw[@"doubles"] : @{};
    for (NSString *key in doubles) {
        NSDictionary *e = doubles[key];
        uint64_t addr = i18_unhex(e[@"addr"]);
        uint64_t obj = i18_unhex(e[@"obj"]);
        uint64_t cls = i18_unhex(e[@"cls"]);
        uint64_t origBits = i18_unhex(e[@"origHex"]);
        uint64_t patchedBits = i18_unhex(e[@"patchedHex"]);
        if (!addr || !i18_isa_matches(obj, cls)) {
            log_user("[I18ANIM] SKIP restore %s (object mismatch)\n", key.UTF8String);
            ctx.skipped++;
            continue;
        }
        uint64_t curBits = 0;
        if (!remote_read(addr, &curBits, sizeof(curBits))) {
            ctx.skipped++;
            continue;
        }
        if (curBits == origBits) {
            ctx.unchanged++;
            continue;
        }
        if (curBits != patchedBits) {
            log_user("[I18ANIM] SKIP restore %s (modified externally: cur=%.4f expected=%.4f)\n",
                     key.UTF8String, i18_bits_double(curBits), i18_bits_double(patchedBits));
            ctx.skipped++;
            continue;
        }
        if (remote_write(addr, &origBits, sizeof(origBits))) {
            uint64_t verify = 0;
            if (remote_read(addr, &verify, sizeof(verify)) && verify == origBits) {
                log_user("[I18ANIM] REST %s -> %.4f\n", key.UTF8String, i18_bits_double(origBits));
                ctx.restored++;
            } else {
                ctx.skipped++;
            }
        } else {
            ctx.skipped++;
        }
    }

    NSDictionary *bools = [raw[@"bools"] isKindOfClass:NSDictionary.class] ? raw[@"bools"] : @{};
    for (NSString *key in bools) {
        NSDictionary *e = bools[key];
        uint64_t addr = i18_unhex(e[@"addr"]);
        uint64_t obj = i18_unhex(e[@"obj"]);
        uint64_t cls = i18_unhex(e[@"cls"]);
        uint8_t orig = [e[@"orig"] boolValue] ? 1 : 0;
        uint8_t patched = [e[@"patched"] boolValue] ? 1 : 0;
        if (!addr || !i18_isa_matches(obj, cls)) {
            log_user("[I18ANIM] SKIP restore %s (object mismatch)\n", key.UTF8String);
            ctx.skipped++;
            continue;
        }
        uint8_t cur = 0;
        if (!remote_read(addr, &cur, 1)) {
            ctx.skipped++;
            continue;
        }
        if (cur == orig) {
            ctx.unchanged++;
            continue;
        }
        if (cur != patched) {
            log_user("[I18ANIM] SKIP restore %s (modified externally)\n", key.UTF8String);
            ctx.skipped++;
            continue;
        }
        if (remote_write(addr, &orig, 1)) {
            uint8_t verify = 0;
            if (remote_read(addr, &verify, 1) && verify == orig) {
                log_user("[I18ANIM] REST %s -> %s\n", key.UTF8String, orig ? "YES" : "NO");
                ctx.restored++;
            } else {
                ctx.skipped++;
            }
        } else {
            ctx.skipped++;
        }
    }

    NSDictionary *methods = [raw[@"methods"] isKindOfClass:NSDictionary.class] ? raw[@"methods"] : @{};
    for (NSString *key in methods) {
        NSDictionary *e = methods[key];
        const char *clsName = [e[@"class"] isKindOfClass:NSString.class] ? [e[@"class"] UTF8String] : NULL;
        const char *selName = [e[@"selector"] isKindOfClass:NSString.class] ? [e[@"selector"] UTF8String] : NULL;
        uint64_t origIMP = i18_unhex(e[@"origIMP"]);
        uint64_t patchedIMP = i18_unhex(e[@"patchedIMP"]);
        if (!clsName || !selName || !origIMP) {
            ctx.skipped++;
            continue;
        }
        uint64_t cls = r_class(clsName);
        uint64_t sel = r_sel(selName);
        uint64_t method = (r_is_objc_ptr(cls) && sel)
            ? r_dlsym_call(R_TIMEOUT, "class_getInstanceMethod",
                           cls, sel, 0, 0, 0, 0, 0, 0)
            : 0;
        uint64_t curIMP = method
            ? r_dlsym_call(R_TIMEOUT, "method_getImplementation",
                           method, 0, 0, 0, 0, 0, 0, 0)
            : 0;
        if (!method || !curIMP) {
            ctx.skipped++;
            continue;
        }
        if (curIMP == origIMP) {
            ctx.unchanged++;
            continue;
        }
        if (curIMP != patchedIMP) {
            log_user("[I18ANIM] SKIP restore hook %s (IMP changed externally)\n", key.UTF8String);
            ctx.skipped++;
            continue;
        }
        r_dlsym_call(R_TIMEOUT, "method_setImplementation",
                     method, origIMP, 0, 0, 0, 0, 0, 0);
        if (r_last_call_ok()) {
            log_user("[I18ANIM] REST hook %s -> origIMP 0x%llx\n",
                     key.UTF8String, (unsigned long long)origIMP);
            ctx.restored++;
        } else {
            ctx.skipped++;
        }
    }

    if (ctx.skipped == 0) {
        [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
    }

    BOOL ok = (ctx.skipped == 0);
    NSString *summary = [NSString stringWithFormat:
        @"Restored: %d reverted, %d already stock, %d skipped.",
        ctx.restored, ctx.unchanged, ctx.skipped];
    log_user("[I18ANIM] %s\n", summary.UTF8String);
    if (outSummary) *outSummary = summary;
    return ok;
}
