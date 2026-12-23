# wg-switch — in-app WireGuard client library for Nintendo Switch homebrew
ifeq ($(strip $(DEVKITPRO)),)
$(error "Please set DEVKITPRO. export DEVKITPRO=<path to>/devkitpro")
endif

TOPDIR := $(CURDIR)
include $(DEVKITPRO)/devkitA64/base_tools
include $(DEVKITPRO)/devkitA64/base_rules

LIBRARY  := libwgswitch
LIBNX    := $(DEVKITPRO)/libnx

WG_NX_DIR := $(TOPDIR)/library/wg-nx
WG_NX_LIB := $(WG_NX_DIR)/libwireguard.a

ARCH     := -march=armv8-a+crc+crypto -mtune=cortex-a57 -mtp=soft -fPIE
CFLAGS   := -g -Wall -Wno-error -O2 -ffunction-sections $(ARCH) -D__SWITCH__ -std=gnu11

INCLUDE  := -I$(TOPDIR)/include \
            -I$(WG_NX_DIR)/include \
            -I$(WG_NX_DIR)/src \
            -I$(WG_NX_DIR)/lwip-relay/include \
            -I$(WG_NX_DIR)/library/crypto \
            -I$(WG_NX_DIR)/library/lwip/src/include \
            -I$(LIBNX)/include \
            -I$(PORTLIBS_PATH)/switch/include

CORE_OBJS := wg_switch.o wg_conf.o wg_classify.o socket_fixed.o
SRCDIR    := $(TOPDIR)/source

.PHONY: all clean

all: $(LIBRARY).a handle_full.o

$(WG_NX_LIB):
	@echo "Building wg-nx..."
	@$(MAKE) -C $(WG_NX_DIR) --no-print-directory

# libwgswitch.a = wg-nx (WireGuard + lwIP) + tunnel/proxy glue
$(LIBRARY).a: $(CORE_OBJS) | $(WG_NX_LIB)
	@echo "Creating $@..."
	@rm -f $@
	@cp $(WG_NX_LIB) $@
	@$(AR) -rcs $@ $(CORE_OBJS)

wg_switch.o:      $(SRCDIR)/wg_switch.c;      @echo $<;  $(CC) -MMD -MP -MF $@.d $(CFLAGS) $(INCLUDE) -c $< -o $@
wg_classify.o:    $(SRCDIR)/wg_classify.c;    @echo $<;  $(CC) -MMD -MP -MF $@.d $(CFLAGS) $(INCLUDE) -c $< -o $@
wg_conf.o:        $(SRCDIR)/wg_conf.c;        @echo $<;  $(CC) -MMD -MP -MF $@.d $(CFLAGS) $(INCLUDE) -c $< -o $@
socket_fixed.o:   socket_fixed.c;             @echo $<;  $(CC) -MMD -MP -MF $@.d $(CFLAGS) $(INCLUDE) -c $< -o $@
handle_full.o:    handle_full.c;              @echo $<;  $(CC) -MMD -MP -MF $@.d $(CFLAGS) $(INCLUDE) -c $< -o $@

clean:
	@echo clean ...
	@rm -f $(LIBRARY).a *.o *.d
	@$(MAKE) -C $(WG_NX_DIR) clean --no-print-directory

-include $(CORE_OBJS:.o=.d)
