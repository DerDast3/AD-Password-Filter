CROSS ?= x86_64-w64-mingw32-
CC := $(CROSS)gcc
WINDMC := $(CROSS)windmc
WINDRES := $(CROSS)windres
HOSTCC ?= cc

CFLAGS := -O2 -Wall -Wextra -DNDEBUG -fstack-protector-strong
WINCFLAGS := $(CFLAGS) -municode -DUNICODE -D_UNICODE
COMMON := common/proto.c common/rex.c common/util.c common/pwdstrength.c

all: build/dastsPwdFilter.dll build/ADpassSvc.exe build/harness.exe build/ADpassGui.exe build/ADpassGui.exe

build:
	mkdir -p build

build/msg.o: pwsvc/messages.mc | build
	$(WINDMC) -h pwsvc -r build pwsvc/messages.mc
	$(WINDRES) -I build build/messages.rc -O coff -o build/msg.o

build/ver_dll.o: common/version_dll.rc common/version.h | build
	$(WINDRES) -I common -I /usr/x86_64-w64-mingw32/include common/version_dll.rc -O coff -o build/ver_dll.o

build/ver_app.o: common/version_app.rc common/version.h | build
	$(WINDRES) -I common -I /usr/x86_64-w64-mingw32/include common/version_app.rc -O coff -o build/ver_app.o

build/dastsPwdFilter.dll: pwdfilter/pwdfilter.c pwdfilter/pipeclient.c pwdfilter/dastsPwdFilter.def $(COMMON) build/ver_dll.o | build
	$(CC) $(CFLAGS) -shared -o $@ pwdfilter/pwdfilter.c pwdfilter/pipeclient.c $(COMMON) build/ver_dll.o pwdfilter/dastsPwdFilter.def -static -static-libgcc -lkernel32 -ladvapi32

build/ADpassSvc.exe: pwsvc/pwsvc.c pwsvc/dllattach.c pwsvc/pplguard.c pwsvc/adquery.c pwsvc/cache.c pwsvc/knowngroups.c pwsvc/patterns.c pwsvc/rules.c pwsvc/events.c common/sids_win.c $(COMMON) build/msg.o build/ver_app.o | build
	$(CC) $(WINCFLAGS) -o $@ pwsvc/pwsvc.c pwsvc/dllattach.c pwsvc/pplguard.c pwsvc/adquery.c pwsvc/cache.c pwsvc/knowngroups.c pwsvc/knownou.c pwsvc/patterns.c pwsvc/rules.c pwsvc/events.c common/sids_win.c $(COMMON) build/msg.o build/ver_app.o -static -ladvapi32 -lwldap32 -lbcrypt -lkernel32 -lws2_32 -lnetapi32 -lversion -lwevtapi

build/harness.exe: test/harness.c pwdfilter/pipeclient.c common/sids_win.c pwsvc/rules.c $(COMMON) build/ver_app.o | build
	$(CC) $(WINCFLAGS) -o $@ test/harness.c pwdfilter/pipeclient.c common/sids_win.c pwsvc/rules.c $(COMMON) build/ver_app.o -static -ladvapi32 -lkernel32 -lnetapi32

build/gui.res: gui/gui.rc gui/app.manifest gui/resource.h gui/doku.rtf common/version.h | build
	$(WINDRES) -I gui -I common -I /usr/x86_64-w64-mingw32/include gui/gui.rc -O coff -o build/gui.res

gui/doku.rtf: DOKU.md md2rtf/mdconvert
	./md2rtf/mdconvert DOKU.md gui/doku.rtf

build/ADpassGui.exe: gui/adpassgui.c gui/adbrowse.c gui/dialogscale.c pwsvc/adquery.c pwsvc/rules.c common/sids_win.c gui/doku.rtf $(COMMON) build/gui.res | build
	$(CC) $(WINCFLAGS) -mwindows -o $@ gui/adpassgui.c gui/adbrowse.c gui/dialogscale.c pwsvc/adquery.c pwsvc/rules.c common/sids_win.c $(COMMON) build/gui.res -static -lcomctl32 -ladvapi32 -lkernel32 -lgdi32 -luser32 -lwldap32 -lnetapi32

host-selftest: test/harness.c pwsvc/rules.c $(COMMON) common/sids_host.c | build
	$(HOSTCC) $(CFLAGS) -I common -o build/harness_host test/harness.c common/sids_host.c pwsvc/rules.c $(COMMON)
	./build/harness_host selftest

test: host-selftest

audit:
	./tools/audit_fmt.sh

doku-rtf: gui/doku.rtf

clean:
	rm -rf build

.PHONY: all test host-selftest clean
