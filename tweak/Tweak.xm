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
+ (void)clearLicenseCache;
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

+ (void)clearLicenseCache {
    [self remove:kAVHIKeyAccount];
    [self remove:kAVHIExpAccount];
    [self remove:kAVHILabelAccount];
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

static UIImage *AVHILoadLogoImage(void) {
    NSString *bundlePath = [[NSBundle mainBundle] pathForResource:@"AVHI" ofType:@"bundle"];
    if (bundlePath.length) {
        UIImage *img = [UIImage imageWithContentsOfFile:[bundlePath stringByAppendingPathComponent:@"logo.png"]];
        if (img) return img;
    }
    return [UIImage imageNamed:@"logo.png"];
}

@interface AVHILoginController : UIViewController <UITextFieldDelegate>
@property (nonatomic, copy) void (^onSuccess)(NSDictionary *payload);
@property (nonatomic, strong) UITextField *keyField;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIButton *verifyButton;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@property (nonatomic, copy) NSString *initialStatusMessage;
@end

@implementation AVHILoginController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.024 green:0.031 blue:0.059 alpha:0.96];

    UIView *card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.055 green:0.071 blue:0.122 alpha:1.0];
    card.layer.cornerRadius = 22;
    card.layer.borderWidth = 1;
    card.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.10].CGColor;
    [self.view addSubview:card];

    UIImage *logoImg = AVHILoadLogoImage();
    UIView *logoContainer = [[UIView alloc] init];
    logoContainer.translatesAutoresizingMaskIntoConstraints = NO;
    logoContainer.backgroundColor = [UIColor colorWithRed:0.388 green:0.400 blue:0.945 alpha:1.0];
    logoContainer.layer.cornerRadius = 16;
    logoContainer.clipsToBounds = YES;
    [card addSubview:logoContainer];

    if (logoImg) {
        UIImageView *iv = [[UIImageView alloc] initWithImage:logoImg];
        iv.translatesAutoresizingMaskIntoConstraints = NO;
        iv.contentMode = UIViewContentModeScaleAspectFill;
        [logoContainer addSubview:iv];
        [NSLayoutConstraint activateConstraints:@[
            [iv.topAnchor constraintEqualToAnchor:logoContainer.topAnchor],
            [iv.bottomAnchor constraintEqualToAnchor:logoContainer.bottomAnchor],
            [iv.leadingAnchor constraintEqualToAnchor:logoContainer.leadingAnchor],
            [iv.trailingAnchor constraintEqualToAnchor:logoContainer.trailingAnchor],
        ]];
    } else {
        UILabel *abbr = [[UILabel alloc] init];
        abbr.translatesAutoresizingMaskIntoConstraints = NO;
        abbr.text = @"AV";
        abbr.textColor = UIColor.whiteColor;
        abbr.font = [UIFont systemFontOfSize:22 weight:UIFontWeightBlack];
        [logoContainer addSubview:abbr];
        [NSLayoutConstraint activateConstraints:@[
            [abbr.centerXAnchor constraintEqualToAnchor:logoContainer.centerXAnchor],
            [abbr.centerYAnchor constraintEqualToAnchor:logoContainer.centerYAnchor],
        ]];
    }

    UILabel *title = [[UILabel alloc] init];
    title.translatesAutoresizingMaskIntoConstraints = NO;
    title.text = @"AVHI";
    title.textColor = UIColor.whiteColor;
    title.font = [UIFont systemFontOfSize:24 weight:UIFontWeightBold];
    title.textAlignment = NSTextAlignmentCenter;
    [card addSubview:title];

    UILabel *subtitle = [[UILabel alloc] init];
    subtitle.translatesAutoresizingMaskIntoConstraints = NO;
    subtitle.text = @"Enter your AVHI license key";
    subtitle.textColor = [UIColor colorWithWhite:1.0 alpha:0.58];
    subtitle.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    subtitle.textAlignment = NSTextAlignmentCenter;
    [card addSubview:subtitle];

    self.keyField = [[UITextField alloc] init];
    self.keyField.translatesAutoresizingMaskIntoConstraints = NO;
    self.keyField.backgroundColor = [UIColor colorWithRed:0.031 green:0.043 blue:0.078 alpha:1.0];
    self.keyField.textColor = UIColor.whiteColor;
    self.keyField.tintColor = [UIColor colorWithRed:0.388 green:0.400 blue:0.945 alpha:1.0];
    self.keyField.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightSemibold];
    self.keyField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    self.keyField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.keyField.returnKeyType = UIReturnKeyDone;
    self.keyField.delegate = self;
    self.keyField.layer.cornerRadius = 12;
    self.keyField.layer.borderWidth = 1;
    self.keyField.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.12].CGColor;
    self.keyField.attributedPlaceholder = [[NSAttributedString alloc]
        initWithString:@"AVHI-XXXX-XXXXX-XXX"
            attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:1.0 alpha:0.35]}];
    UIView *pad = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 14, 1)];
    self.keyField.leftView = pad;
    self.keyField.leftViewMode = UITextFieldViewModeAlways;
    NSString *savedKey = [AVHIKeychain get:kAVHIKeyAccount];
    if (savedKey.length) self.keyField.text = savedKey;
    [card addSubview:self.keyField];

    self.verifyButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.verifyButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.verifyButton setTitle:@"Verify License" forState:UIControlStateNormal];
    [self.verifyButton setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    self.verifyButton.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
    self.verifyButton.backgroundColor = [UIColor colorWithRed:0.388 green:0.400 blue:0.945 alpha:1.0];
    self.verifyButton.layer.cornerRadius = 12;
    [self.verifyButton addTarget:self action:@selector(verifyTapped) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:self.verifyButton];

    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.spinner.translatesAutoresizingMaskIntoConstraints = NO;
    self.spinner.color = UIColor.whiteColor;
    self.spinner.hidesWhenStopped = YES;
    [card addSubview:self.spinner];

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLabel.textColor = [UIColor colorWithRed:0.98 green:0.64 blue:0.64 alpha:1.0];
    self.statusLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightMedium];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.numberOfLines = 2;
    if (self.initialStatusMessage.length) {
        self.statusLabel.text = self.initialStatusMessage;
    }
    [card addSubview:self.statusLabel];

    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:340],

        [logoContainer.topAnchor constraintEqualToAnchor:card.topAnchor constant:24],
        [logoContainer.centerXAnchor constraintEqualToAnchor:card.centerXAnchor],
        [logoContainer.widthAnchor constraintEqualToConstant:62],
        [logoContainer.heightAnchor constraintEqualToConstant:62],

        [title.topAnchor constraintEqualToAnchor:logoContainer.bottomAnchor constant:14],
        [title.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [title.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],

        [subtitle.topAnchor constraintEqualToAnchor:title.bottomAnchor constant:4],
        [subtitle.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [subtitle.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],

        [self.keyField.topAnchor constraintEqualToAnchor:subtitle.bottomAnchor constant:20],
        [self.keyField.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [self.keyField.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
        [self.keyField.heightAnchor constraintEqualToConstant:46],

        [self.verifyButton.topAnchor constraintEqualToAnchor:self.keyField.bottomAnchor constant:14],
        [self.verifyButton.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [self.verifyButton.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
        [self.verifyButton.heightAnchor constraintEqualToConstant:46],

        [self.spinner.centerYAnchor constraintEqualToAnchor:self.verifyButton.centerYAnchor],
        [self.spinner.trailingAnchor constraintEqualToAnchor:self.verifyButton.trailingAnchor constant:-14],

        [self.statusLabel.topAnchor constraintEqualToAnchor:self.verifyButton.bottomAnchor constant:12],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
        [self.statusLabel.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-22],
    ]];
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    [self verifyTapped];
    return YES;
}

- (void)verifyTapped {
    NSString *rawKey = [[self.keyField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString];
    if (rawKey.length < 6) {
        self.statusLabel.text = @"Please enter a valid AVHI license key.";
        return;
    }

    self.verifyButton.enabled = NO;
    self.statusLabel.textColor = [UIColor colorWithWhite:1.0 alpha:0.7];
    self.statusLabel.text = @"Checking license...";
    [self.spinner startAnimating];

    NSDictionary *body = @{@"key": rawKey, @"device_id": AVHIDeviceID()};
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:kAVHIEndpoint]];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 12.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    __weak typeof(self) weakSelf = self;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                __strong typeof(weakSelf) strongSelf = weakSelf;
                if (!strongSelf) return;

                [strongSelf.spinner stopAnimating];
                strongSelf.verifyButton.enabled = YES;

                NSDictionary *json = data.length ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
                if (!error && [json[@"valid"] boolValue]) {
                    [AVHIKeychain set:rawKey forAccount:kAVHIKeyAccount];
                    if ([json[@"expires_at"] isKindOfClass:NSString.class]) [AVHIKeychain set:json[@"expires_at"] forAccount:kAVHIExpAccount];
                    if ([json[@"duration_label"] isKindOfClass:NSString.class]) [AVHIKeychain set:json[@"duration_label"] forAccount:kAVHILabelAccount];
                    strongSelf.statusLabel.textColor = [UIColor colorWithRed:0.43 green:0.91 blue:0.72 alpha:1.0];
                    strongSelf.statusLabel.text = @"AVHI unlocked.";
                    if (strongSelf.onSuccess) strongSelf.onSuccess(json ?: @{});
                } else {
                    [AVHIKeychain clearLicenseCache];
                    NSString *msg = [json[@"message"] isKindOfClass:NSString.class] ? json[@"message"] : (error.localizedDescription ?: @"Verification failed.");
                    strongSelf.statusLabel.textColor = [UIColor colorWithRed:0.98 green:0.64 blue:0.64 alpha:1.0];
                    strongSelf.statusLabel.text = msg;
                }
            });
        }] resume];
}
@end

static UIWindow *AVHIActiveWindow(void) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if ([scene isKindOfClass:UIWindowScene.class]) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            for (UIWindow *w in ws.windows) if (w.isKeyWindow) return w;
            if (ws.windows.firstObject) return ws.windows.firstObject;
        }
    }
    return nil;
}

static BOOL gAVHIUnlocked = NO;

static void AVHIActivateFeatures(NSDictionary *payload) {
    if (gAVHIUnlocked) return;
    gAVHIUnlocked = YES;
    // Move your old Yumi Fov feature hooks/menu setup into this block.
    (void)payload;
}

static void AVHIDeactivateFeatures(void) {
    gAVHIUnlocked = NO;
    // Optional: hide/disable your menu or hooks here if your tweak supports runtime lock.
}

static void AVHIShowLoginControllerWithMessage(NSString *message) {
    UIWindow *w = AVHIActiveWindow();
    UIViewController *t = w.rootViewController;
    while (t.presentedViewController) t = t.presentedViewController;
    if (!w || !t) return;

    if ([t isKindOfClass:AVHILoginController.class]) {
        AVHILoginController *existing = (AVHILoginController *)t;
        if (message.length) {
            existing.statusLabel.textColor = [UIColor colorWithRed:0.98 green:0.64 blue:0.64 alpha:1.0];
            existing.statusLabel.text = message;
        }
        return;
    }

    AVHILoginController *vc = [[AVHILoginController alloc] init];
    vc.modalPresentationStyle = UIModalPresentationOverFullScreen;
    vc.modalTransitionStyle = UIModalTransitionStyleCrossDissolve;
    vc.initialStatusMessage = message;

    __weak AVHILoginController *weakVC = vc;
    vc.onSuccess = ^(NSDictionary *payload) {
        AVHIActivateFeatures(payload);
        __strong AVHILoginController *strongVC = weakVC;
        if (strongVC) {
            [strongVC dismissViewControllerAnimated:YES completion:nil];
        }
    };

    [t presentViewController:vc animated:YES completion:nil];
}

static void AVHIVerifySavedKeyOnServer(void (^completion)(BOOL valid, NSString *message, NSDictionary *json)) {
    NSString *savedKey = [AVHIKeychain get:kAVHIKeyAccount];
    if (!savedKey.length) {
        completion(NO, @"No saved license key.", nil);
        return;
    }

    NSDictionary *body = @{@"key": savedKey, @"device_id": AVHIDeviceID()};
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:kAVHIEndpoint]];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 12.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    [[[NSURLSession sharedSession] dataTaskWithRequest:req
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                NSDictionary *json = data.length ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
                if (!error && [json[@"valid"] boolValue]) {
                    if ([json[@"expires_at"] isKindOfClass:NSString.class]) [AVHIKeychain set:json[@"expires_at"] forAccount:kAVHIExpAccount];
                    if ([json[@"duration_label"] isKindOfClass:NSString.class]) [AVHIKeychain set:json[@"duration_label"] forAccount:kAVHILabelAccount];
                    completion(YES, nil, json ?: @{});
                } else {
                    if (!error) {
                        [AVHIKeychain clearLicenseCache];
                    }
                    NSString *msg = [json[@"message"] isKindOfClass:NSString.class] ? json[@"message"] : (error.localizedDescription ?: @"Key revoked or invalid.");
                    completion(NO, msg, json);
                }
            });
        }] resume];
}

static void AVHIPresentLoginIfNeeded(void) {
    static BOOL checking = NO;
    static NSInteger retries = 0;
    if (checking) return;

    UIWindow *win = AVHIActiveWindow();
    UIViewController *top = win.rootViewController;
    while (top.presentedViewController) top = top.presentedViewController;

    if (!win || !top) {
        if (retries < 25) {
            retries++;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                AVHIPresentLoginIfNeeded();
            });
        }
        return;
    }
    retries = 0;

    NSString *savedKey = [AVHIKeychain get:kAVHIKeyAccount];
    if (!savedKey.length) {
        AVHIShowLoginControllerWithMessage(@"No saved license key.");
        return;
    }

    checking = YES;
    AVHIVerifySavedKeyOnServer(^(BOOL valid, NSString *message, NSDictionary *json) {
        checking = NO;
        if (valid) {
            AVHIActivateFeatures(json);
        } else {
            AVHIDeactivateFeatures();
            AVHIShowLoginControllerWithMessage(message);
        }
    });
}

%ctor {
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *note) {
        AVHIPresentLoginIfNeeded();
    }];
}
