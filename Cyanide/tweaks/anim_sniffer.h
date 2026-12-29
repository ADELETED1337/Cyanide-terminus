//
//  anim_sniffer.h
//  Cyanide
//
//  Read-only Objective-C runtime inspector for SpringBoard app open/close
//  animation settings, classes, ivars, and methods.
//

#ifndef anim_sniffer_h
#define anim_sniffer_h

#import <stdbool.h>
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Path where the most recent dump is stored inside the app's Documents folder.
NSString *anim_sniffer_report_path(void);

// Runs the read-only inspection inside an already-open SpringBoard RemoteCall
// session. When deepScan is true, also scans SpringBoard, SpringBoardHome,
// and SpringBoardFoundation images for animation/glass/transition class names.
// Returns true if the report file was written successfully.
bool anim_sniffer_run_in_session(bool deepScan, NSString * _Nullable * _Nullable outSummary);

NS_ASSUME_NONNULL_END

#endif
