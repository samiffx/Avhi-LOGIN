#import <UIKit/UIKit.h>
#import <Security/Security.h>

static NSString *const kAVHIEndpoint     = @"https://avhi.sksami8080.workers.dev/api/verify";
static NSString *const kAVHIService      = @"com.avhi.keypanel";
static NSString *const kAVHIKeyAccount   = @"saved_license_key";
static NSString *const kAVHIDevAccount   = @"device_id";
static NSString *const kAVHIExpAccount   = @"expires_at";
static NSString *const kAVHILabelAccount = @"duration_label";

@interface AVHIKeychain : NSObject
+ (NSString *)get:(NSString *)account;
+ (void)set:(NSString *)value forAccount:(NSString *)account;
+ (void)remove:(NSString *)account;
@end

@implementation AVHIKeychain
+ (NSMutableDictionary *)queryForAccount:(NSString *)account {
    return [@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kAVHIService,
        (__bridge id)kSecAttrAccount: account,
    } mutableCopy];
}

+ (NSString *)get:(NSString *)account {
    NSMutableDictionary *q = [self queryForAccount:account];
    q[(__bridge id)kSecReturnData] = @YES;
    q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef outData = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &outData) == errSecSuccess && outData) {
        NSData *data = (__bridge_transfer NSData *)outData;
        return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    }
    return nil;
}

+ (void)set:(NSString *)value forAccount:(NSString *)account {
    [self remove:account];
    if (!value.length) return;
    NSMutableDictionary *q = [self queryForAccount:account];
    q[(__bridge id)kSecValueData] = [value dataUsingEncoding:NSUTF8StringEncoding];
    SecItemAdd((__bridge CFDictionaryRef)q, NULL);
}

+ (void)remove:(NSString *)account {
    SecItemDelete((__bridge CFDictionaryRef)[self queryForAccount:account]);
}
@end

static NSString *AVHIDeviceID(void) {
    NSString *saved = [AVHIKeychain get:kAVHIDevAccount];
    if (saved.length > 0) return saved;
    NSString *idfv = [UIDevice currentDevice].identifierForVendor.UUIDString;
    NSString *dev = idfv.length ? idfv : [[NSUUID UUID] UUIDString];
    [AVHIKeychain set:dev forAccount:kAVHIDevAccount];
    return dev;
}

static BOOL AVHIHasValidLocalCache(void) {
    NSString *key = [AVHIKeychain get:kAVHIKeyAccount];
    NSString *exp = [AVHIKeychain get:kAVHIExpAccount];
    if (!key.length || !exp.length) return NO;

    NSISO8601DateFormatter *fmt = [[NSISO8601DateFormatter alloc] init];
    fmt.formatOptions = NSISO8601DateFormatWithInternetDateTime
