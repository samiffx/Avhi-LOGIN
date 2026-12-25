TARGET := iphone:clang:latest:15.0
INSTALL_TARGET_PROCESSES = SpringBoard

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = AVHI
AVHI_FILES = Tweak.xm
AVHI_FRAMEWORKS = UIKit Security Foundation
AVHI_CFLAGS = -fobjc-arc -Wno-deprecated-declarations

include $(THEOS_MAKE_FILES)/tweak.mk
