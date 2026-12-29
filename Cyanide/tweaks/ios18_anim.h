//
//  ios18_anim.h
//  Cyanide
//
//  RAM-only SpringBoard app open/close animation tweaker targeting iOS 18-style
//  motion, blur settling, wallpaper zoom, and corner rounding on iOS 27.
//  All changes are journaled per SpringBoard PID + boot session UUID and can
//  be reverted cleanly in-session or by respringing/rebooting.
//

#ifndef ios18_anim_h
#define ios18_anim_h

#import <stdbool.h>
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef struct {
    // Shape & glass toggles
    bool disableGlassHighlight;
    bool disableRoundCornersSwipeUp;
    bool disableMorphWithZoom;

    // Wallpaper zoom
    double wallpaperScaleInApp;         // SBFluidSwitcherAnimationSettings._wallpaperScaleInApplication
    double wallpaperScaleResponse;      // _wallpaperScaleSettings._response
    double wallpaperScaleDamping;       // _wallpaperScaleSettings._dampingRatio

    // Backdrop blur & home icon fade
    double backdropBlurResponse;        // _backdropBlurSettings._response
    double backdropBlurDamping;         // _backdropBlurSettings._dampingRatio
    double homeScreenBlurInApp;         // _homeScreenBlurInApplication
    double centerZoomInitialBlur;       // _homeScreenCenterZoomInitialBlur
    double iconFadeInResponse;          // _iconFadeInSettings._response

    // Genie launch curve & corner delays
    double genieCenterRowResponse;      // _genieFullScreenCenterRowZoomUpSettings._response
    double genieEdgeRowResponse;        // _genieFullScreenEdgeRowZoomUpSettings._response
    double genieCornerToAppDelay;       // _genieCornerRadiusToAppResetDelay
    double genieCornerToHomeDelay;      // _genieCornerRadiusToHomeResetDelay
    double appToSwitcherCornerResponse; // _appToSwitcherCornerRadiusSettings._response
} IOS18AnimConfig;

// Fills out with the iOS 18-style preset values (default).
void ios18_anim_preset_ios18(IOS18AnimConfig *out);

// Fills out with the verified stock iOS 27.0.1 (24A446) values.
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
