//
//  ios18_anim.h
//  Cyanide
//
//  RAM-only SpringBoard app open/close animation tweaker backed by exact
//  binary diffs between iOS 18.5 (22F76) and iOS 27.0.1 (24A446).
//  All changes are journaled per SpringBoard PID + boot session UUID and can
//  be reverted cleanly in-session or by respringing/rebooting.
//

#ifndef ios18_anim_h
#define ios18_anim_h

#import <stdbool.h>
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef struct {
    // Genie & Liquid Glass runtime hooks (iOS 27-only subsystems)
    bool disableGenieEffect;            // genieAttributesForAppLayout: -> nil + SBSwitcherGenieAttributes.active -> NO
    bool disableGeniePillCorners;       // cornerRadiiForIndex: -> super (skips min(w,h)*0.5 pill rounding)
    bool disableGlassHighlight;         // supportsGlassHighlight -> NO
    bool disableRoundCornersSwipeUp;    // SBAppSwitcherSettings._shouldRoundCornersDuringSwipeUp = NO
    bool disableMorphWithZoom;          // SBHCrossfadeAcceleratedAppSuspendSettings._morphWithZoom = NO

    // Exact iOS 18.5 vs 27.0.1 diffs
    double wallpaperScaleInApp;         // 18.5: 1.20 | 27.0.1: 1.00
    double homeScreenOpacityDamping;    // 18.5: 0.601 | 27.0.1: 1.000
    double homeScreenOpacityResponse;   // 18.5: 0.444 | 27.0.1: 0.230
    double genieCenterRowDamping;       // 18.5 (homeGestureCenterRow): 1.100 | 27.0.1 (genie): 1.000
    double genieCenterRowResponse;      // 18.5 (homeGestureCenterRow): 0.300 | 27.0.1 (genie): 0.240
    double genieEdgeRowDamping;         // 18.5 (homeGestureEdgeRow):   1.100 | 27.0.1 (genie): 1.000
    double genieEdgeRowResponse;        // 18.5 (homeGestureEdgeRow):   0.340 | 27.0.1 (genie): 0.240
    double genieCornerToAppDelay;       // 27.0.1: 0.060 (0.000 kills reset delay)
    double genieCornerToHomeDelay;      // 27.0.1: 0.120 (0.000 kills reset delay)

    // Identical between 18.5 and 27.0.1 by default, kept tunable
    double wallpaperScaleResponse;      // both: 0.750
    double wallpaperScaleDamping;       // both: 1.300
    double backdropBlurResponse;        // both: 0.574
    double backdropBlurDamping;         // both: 0.776
    double homeScreenBlurInApp;         // both: 1.000
    double centerZoomInitialBlur;       // both (iPhone): 44.0
    double appToSwitcherCornerResponse; // both: 0.531
    double iconFadeInResponse;          // both: 0.500
} IOS18AnimConfig;

// Fills out with the exact iOS 18.5 (22F76) binary-backed preset.
void ios18_anim_preset_ios18(IOS18AnimConfig *out);

// Fills out with the exact stock iOS 27.0.1 (24A446) values.
void ios18_anim_preset_stock(IOS18AnimConfig *out);

// Path to the per-SpringBoard-PID undo journal inside Documents/.
NSString *ios18_anim_journal_path(void);

// Applies cfg in an already-open SpringBoard RemoteCall session.
// Originals are saved once per (boot_uuid, sb_pid) before the first write.
bool ios18_anim_apply_in_session(const IOS18AnimConfig *cfg,
                                 NSString * _Nullable * _Nullable outSummary);

// Restores every journaled value and method IMP for the current SpringBoard
// PID + boot session UUID inside an already-open RemoteCall session.
bool ios18_anim_restore_stock_in_session(NSString * _Nullable * _Nullable outSummary);

NS_ASSUME_NONNULL_END

#endif
