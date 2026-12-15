TARGET := iphone:clang:latest:16.0
ARCHS = arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = MultiKaTalkFix

MultiKaTalkFix_FILES = fishhook.c MultiKaTalkFix.m
MultiKaTalkFix_CFLAGS = -fobjc-arc
MultiKaTalkFix_FRAMEWORKS = Foundation Security Intents
MultiKaTalkFix_INSTALL_PATH = /Library/MobileSubstrate/DynamicLibraries
MultiKaTalkFix_LDFLAGS = -install_name @rpath/MultiKaTalkFix.dylib

include $(THEOS_MAKE_PATH)/library.mk
