#import <Foundation/Foundation.h>
#import <Intents/Intents.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import "fishhook.h"

static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef query, CFTypeRef *result);
static OSStatus (*orig_SecItemAdd)(CFDictionaryRef attributes, CFTypeRef *result);
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef query, CFDictionaryRef attributesToUpdate);
static OSStatus (*orig_SecItemDelete)(CFDictionaryRef query);

static NSURL *(*orig_containerURLForGroup)(id self, SEL _cmd, NSString *groupIdentifier);
static id (*orig_initWithSuiteName)(id self, SEL _cmd, NSString *suitename);
static INSiriAuthorizationStatus (*orig_siriAuthorizationStatus)(id self, SEL _cmd);

static NSString *gAppKeychainAccessGroup = nil;

static NSString *resolveCurrentAccessGroup(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSDictionary *probe = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrAccount: @"mkf_probe_account",
            (__bridge id)kSecAttrService: @"mkf_probe_service",
            (__bridge id)kSecReturnAttributes: @YES,
        };

        if (orig_SecItemDelete) {
            orig_SecItemDelete((__bridge CFDictionaryRef)probe);
        }

        CFTypeRef added = NULL;
        OSStatus addStatus = orig_SecItemAdd
            ? orig_SecItemAdd((__bridge CFDictionaryRef)probe, &added)
            : errSecUnimplemented;

        if (addStatus == errSecSuccess && added && CFGetTypeID(added) == CFDictionaryGetTypeID()) {
            NSDictionary *attrs = (__bridge NSDictionary *)added;
            gAppKeychainAccessGroup = [attrs[(__bridge id)kSecAttrAccessGroup] copy];
        } else if (orig_SecItemCopyMatching) {
            CFTypeRef matched = NULL;
            if (orig_SecItemCopyMatching((__bridge CFDictionaryRef)probe, &matched) == errSecSuccess &&
                matched && CFGetTypeID(matched) == CFDictionaryGetTypeID()) {
                NSDictionary *attrs = (__bridge NSDictionary *)matched;
                gAppKeychainAccessGroup = [attrs[(__bridge id)kSecAttrAccessGroup] copy];
            }
            if (matched) CFRelease(matched);
        }

        if (added) CFRelease(added);
        if (orig_SecItemDelete) {
            orig_SecItemDelete((__bridge CFDictionaryRef)probe);
        }
    });
    return gAppKeychainAccessGroup;
}

static CFDictionaryRef copyRewrittenSecDictionary(CFDictionaryRef dict, BOOL forceReplaceGroup) {
    if (!dict) return NULL;

    NSString *targetGroup = resolveCurrentAccessGroup();
    if (!targetGroup.length) {
        return (CFDictionaryRef)CFRetain(dict);
    }

    BOOL hasGroupKey = CFDictionaryContainsKey(dict, kSecAttrAccessGroup);
    if (!hasGroupKey && !forceReplaceGroup) {
        return (CFDictionaryRef)CFRetain(dict);
    }

    CFMutableDictionaryRef mutable = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, dict);
    if (!mutable) {
        return (CFDictionaryRef)CFRetain(dict);
    }

    if (hasGroupKey) {
        CFDictionarySetValue(mutable, kSecAttrAccessGroup, (__bridge const void *)targetGroup);
    }
    return mutable;
}

static OSStatus hook_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    CFDictionaryRef fixed = copyRewrittenSecDictionary(query, NO);
    OSStatus status = orig_SecItemCopyMatching(fixed ?: query, result);
    if (fixed) CFRelease(fixed);
    return status;
}

static OSStatus hook_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
    CFDictionaryRef fixed = copyRewrittenSecDictionary(attributes, NO);
    OSStatus status = orig_SecItemAdd(fixed ?: attributes, result);
    if (fixed) CFRelease(fixed);
    return status;
}

static OSStatus hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) {
    CFDictionaryRef fixedQuery = copyRewrittenSecDictionary(query, NO);
    CFDictionaryRef fixedAttrs = copyRewrittenSecDictionary(attributesToUpdate, NO);
    OSStatus status = orig_SecItemUpdate(fixedQuery ?: query, fixedAttrs ?: attributesToUpdate);
    if (fixedQuery) CFRelease(fixedQuery);
    if (fixedAttrs) CFRelease(fixedAttrs);
    return status;
}

static OSStatus hook_SecItemDelete(CFDictionaryRef query) {
    CFDictionaryRef fixed = copyRewrittenSecDictionary(query, NO);
    OSStatus status = orig_SecItemDelete(fixed ?: query);
    if (fixed) CFRelease(fixed);
    return status;
}

static NSURL *hook_containerURLForSecurityApplicationGroupIdentifier(id self, SEL _cmd, NSString *groupIdentifier) {
    if (!groupIdentifier.length) {
        return orig_containerURLForGroup ? orig_containerURLForGroup(self, _cmd, groupIdentifier) : nil;
    }

    NSString *sanitized = [[groupIdentifier stringByReplacingOccurrencesOfString:@"/" withString:@"_"]
                           stringByReplacingOccurrencesOfString:@".." withString:@"_"];
    NSString *base = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/FakeGroupContainers"];
    NSString *targetPath = [base stringByAppendingPathComponent:sanitized];
    NSURL *targetURL = [NSURL fileURLWithPath:targetPath isDirectory:YES];

    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:targetPath]) {
        [fm createDirectoryAtURL:targetURL withIntermediateDirectories:YES attributes:nil error:nil];
    }
    return targetURL;
}

static id hook_initWithSuiteName(id self, SEL _cmd, NSString *suitename) {
    if (suitename.length && [suitename hasPrefix:@"group."]) {
        NSString *bundleID = [NSBundle mainBundle].bundleIdentifier ?: @"app.sideload";
        NSString *localSuite = [NSString stringWithFormat:@"%@.fakegroup.%@", bundleID, suitename];
        return orig_initWithSuiteName(self, _cmd, localSuite);
    }
    return orig_initWithSuiteName(self, _cmd, suitename);
}

static INSiriAuthorizationStatus hook_siriAuthorizationStatus(id self, SEL _cmd) {
    return INSiriAuthorizationStatusDenied;
}

static void swizzleInstanceMethod(Class cls, SEL selector, IMP replacement, IMP *originalOut) {
    if (!cls) return;
    Method method = class_getInstanceMethod(cls, selector);
    if (!method) return;
    if (originalOut) {
        *originalOut = method_getImplementation(method);
    }
    if (!class_addMethod(cls, selector, replacement, method_getTypeEncoding(method))) {
        method_setImplementation(method, replacement);
    }
}

static void swizzleClassMethod(Class cls, SEL selector, IMP replacement, IMP *originalOut) {
    if (!cls) return;
    Class metaCls = object_getClass(cls);
    Method method = class_getClassMethod(cls, selector);
    if (!method || !metaCls) return;
    if (originalOut) {
        *originalOut = method_getImplementation(method);
    }
    if (!class_addMethod(metaCls, selector, replacement, method_getTypeEncoding(method))) {
        method_setImplementation(method, replacement);
    }
}

__attribute__((constructor))
static void MultiKaTalkFixInit(void) {
    struct rebinding rebindings[] = {
        {"SecItemCopyMatching", (void *)hook_SecItemCopyMatching, (void **)&orig_SecItemCopyMatching},
        {"SecItemAdd",          (void *)hook_SecItemAdd,          (void **)&orig_SecItemAdd},
        {"SecItemUpdate",       (void *)hook_SecItemUpdate,       (void **)&orig_SecItemUpdate},
        {"SecItemDelete",       (void *)hook_SecItemDelete,       (void **)&orig_SecItemDelete},
    };
    rebind_symbols(rebindings, sizeof(rebindings) / sizeof(rebindings[0]));

    swizzleInstanceMethod([NSFileManager class],
                          @selector(containerURLForSecurityApplicationGroupIdentifier:),
                          (IMP)hook_containerURLForSecurityApplicationGroupIdentifier,
                          (IMP *)&orig_containerURLForGroup);

    swizzleInstanceMethod([NSUserDefaults class],
                          @selector(initWithSuiteName:),
                          (IMP)hook_initWithSuiteName,
                          (IMP *)&orig_initWithSuiteName);

    Class inPreferences = NSClassFromString(@"INPreferences");
    if (inPreferences) {
        swizzleClassMethod(inPreferences,
                           @selector(siriAuthorizationStatus),
                           (IMP)hook_siriAuthorizationStatus,
                           (IMP *)&orig_siriAuthorizationStatus);
    }

    NSLog(@"[MultiKaTalkFix] Loaded (Keychain + AppGroup + AppGroupUserDefaults + Siri)");
}
