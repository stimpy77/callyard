#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/AuthSession.h>
#include <stdint.h>
#include <string.h>

// Status codes returned to Rust:
//  0 = Approved (Touch ID / Apple Watch / macOS device owner authentication succeeded)
//  1 = Denied / Cancelled by user
//  2 = Unavailable (non-interactive / headless / no GUI / biometrics+passcode unavailable)
//  3 = Error (unexpected LocalAuthentication failure)
//  4 = TimedOut (prompt timed out after 120s)
int32_t callyard_local_auth_prompt(
    const char *reason_utf8,
    char *err_buf,
    size_t err_buf_len
) {
    @autoreleasepool {
        SecuritySessionId sec_sid = 0;
        SessionAttributeBits sec_attrs = 0;
        OSStatus sec_status = SessionGetInfo(callerSecuritySession, &sec_sid, &sec_attrs);
        if (sec_status == errSessionSuccess && (sec_attrs & sessionHasGraphicAccess) == 0) {
            if (err_buf != NULL && err_buf_len > 0) {
                strlcpy(err_buf, "no macOS graphic session access", err_buf_len);
            }
            return 2;
        }

        LAContext *ctx = [[LAContext alloc] init];
        NSError *canErr = nil;
        if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&canErr]) {
            if (err_buf != NULL && err_buf_len > 0) {
                const char *msg = canErr ? [[canErr localizedDescription] UTF8String]
                                         : "LocalAuthentication unavailable";
                strlcpy(err_buf, msg ? msg : "LocalAuthentication unavailable", err_buf_len);
            }
            return 2;
        }

        NSString *reason = reason_utf8
            ? [NSString stringWithUTF8String:reason_utf8]
            : @"Authorize Callyard operator action";
        if (!reason || [reason length] == 0) {
            reason = @"Authorize Callyard operator action";
        }

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block int32_t result_code = 3;
        __block NSString *err_msg = nil;

        [ctx evaluatePolicy:LAPolicyDeviceOwnerAuthentication
            localizedReason:reason
                      reply:^(BOOL success, NSError *evalErr) {
            if (success) {
                result_code = 0;
            } else if (evalErr && (evalErr.code == LAErrorUserCancel
                                   || evalErr.code == LAErrorAppCancel
                                   || evalErr.code == LAErrorAuthenticationFailed)) {
                result_code = 1;
                err_msg = [evalErr localizedDescription];
            } else if (evalErr && (evalErr.code == LAErrorNotInteractive
                                   || evalErr.code == LAErrorBiometryNotAvailable
                                   || evalErr.code == LAErrorPasscodeNotSet
                                   || evalErr.code == LAErrorSystemCancel)) {
                result_code = 2;
                err_msg = [evalErr localizedDescription];
            } else {
                result_code = 3;
                err_msg = evalErr ? [evalErr localizedDescription] : @"LocalAuthentication failed";
            }
            dispatch_semaphore_signal(sem);
        }];

        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)120 * NSEC_PER_SEC);
        if (dispatch_semaphore_wait(sem, timeout) != 0) {
            [ctx invalidate];
            if (err_buf != NULL && err_buf_len > 0) {
                strlcpy(err_buf, "Touch ID / authentication timed out after 120s", err_buf_len);
            }
            return 4;
        }

        if (result_code != 0 && err_buf != NULL && err_buf_len > 0) {
            const char *msg = err_msg ? [err_msg UTF8String] : "authentication failed";
            strlcpy(err_buf, msg ? msg : "authentication failed", err_buf_len);
        }
        return result_code;
    }
}
