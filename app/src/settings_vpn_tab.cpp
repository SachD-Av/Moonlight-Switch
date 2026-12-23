//
//  settings_vpn_tab.cpp — programmatic, no XML
//  "VPN" tab: brings the in-app WireGuard tunnel up from a standard
//  wg-quick configuration file on the SD card
//  (sdmc:/config/moonlight-wireguard/wg0.conf). Nothing is stored in
//  Moonlight's own settings: the private key never leaves that file.
//
#include "settings_vpn_tab.hpp"
#include "helper.hpp"
#include "vpn_bridge.h"
#include <borealis.hpp>
#include <borealis/views/scrolling_frame.hpp>
#include <borealis/views/cells/cell_bool.hpp>
#include <borealis/views/cells/cell_detail.hpp>
#include <borealis/views/header.hpp>

using namespace brls::literals;


VpnSettingsTab::VpnSettingsTab() {
    // Build UI programmatically
    brls::ScrollingFrame* scroll = new brls::ScrollingFrame();
    scroll->setAxis(brls::Axis::COLUMN);
    scroll->setGrow(1.0f);

    brls::Box* content = new brls::Box();
    content->setAxis(brls::Axis::COLUMN);
    content->setAlignItems(brls::AlignItems::STRETCH);
    content->setWidth(10000);
    content->setHeight(brls::View::AUTO);

    // ── WireGuard ──────────────────────────────────────────────
    brls::Header* wg_header = new brls::Header();
    wg_header->setTitle("WireGuard");
    content->addView(wg_header);

    wg_btn = new brls::BooleanCell();
    wg_btn->init("vpn/wg_connect"_i18n, false, [this](bool value) {
        if (value) connectVPN();
        else disconnectVPN();
    });
    content->addView(wg_btn);

    wg_conf_cell = new brls::DetailCell();
    wg_conf_cell->setText("vpn/wg_config"_i18n);
    wg_conf_cell->registerClickAction([this](brls::View*) {
        refreshConfigPath();
        return true;
    });
    content->addView(wg_conf_cell);
    refreshConfigPath();

    brls::Label* wg_hint = new brls::Label();
    wg_hint->setFontSize(15);
    wg_hint->setMargins(8, 24, 12, 24);
    wg_hint->setTextColor(nvgRGB(140, 140, 145));
    wg_hint->setText("vpn/wg_hint"_i18n);
    content->addView(wg_hint);

    // ── Status card — Switch-style colored box ─────────────────
    status_card = new brls::Box();
    status_card->setAxis(brls::Axis::COLUMN);
    status_card->setPadding(20, 16, 20, 16);
    status_card->setCornerRadius(8);
    status_card->setMargins(16, 8, 16, 8);
    status_card->setAlignItems(brls::AlignItems::CENTER);

    status_label = new brls::Label();
    status_label->setFontSize(22);
    status_label->setHorizontalAlign(brls::HorizontalAlign::CENTER);
    status_card->addView(status_label);

    status_detail = new brls::Label();
    status_detail->setFontSize(15);
    status_detail->setHorizontalAlign(brls::HorizontalAlign::CENTER);
    status_card->addView(status_detail);

    status_peers = new brls::Label();
    status_peers->setFontSize(14);
    status_peers->setHorizontalAlign(brls::HorizontalAlign::CENTER);
    status_card->addView(status_peers);

    content->addView(status_card);

    scroll->setContentView(content);
    this->addView(scroll);

    // Restore state if already connected
    if (wgs_is_ready())
        showConnected();
    else
        showDisconnected();

    // Keep the "last handshake" line fresh while the tab is visible.
    status_timer.setCallback([this] {
        if (wgs_is_ready()) {
            char buf[384];
            if (wgs_status(buf, sizeof(buf)) > 0)
                status_peers->setText(buf);
        }
    });
    status_timer.start(2000);
}

VpnSettingsTab::~VpnSettingsTab() {
    status_timer.stop();
}

brls::View* VpnSettingsTab::create() {
    return new VpnSettingsTab();
}

void VpnSettingsTab::refreshConfigPath() {
    const char* path = wgs_find_config();
    if (path) {
        wg_conf_cell->setDetailText(path);
    } else {
        wg_conf_cell->setDetailText("vpn/wg_config_missing"_i18n);
    }
}

void VpnSettingsTab::showDisconnected() {
    status_label->setText("vpn/disconnected"_i18n);
    status_label->setTextColor(nvgRGB(180, 180, 185));
    status_card->setBackgroundColor(nvgRGB(50, 50, 55));
    status_detail->setText("");
    status_detail->setTextColor(nvgRGB(140, 140, 145));
    status_peers->setText("");
    status_peers->setTextColor(nvgRGB(120, 120, 125));
    wg_btn->setOn(false, false);
    wg_btn->setEnabled(true);
}

void VpnSettingsTab::showConnected() {
    const char* ip = wgs_get_ip();

    status_label->setText("vpn/connected"_i18n);
    status_label->setTextColor(nvgRGB(130, 220, 140));
    status_card->setBackgroundColor(nvgRGB(30, 55, 40));
    status_detail->setText(ip ? ip : "?");
    status_detail->setTextColor(nvgRGB(180, 200, 185));
    status_peers->setTextColor(nvgRGB(150, 180, 160));
    char buf[384];
    wgs_status(buf, sizeof(buf));
    status_peers->setText(buf);
    wg_btn->setOn(true, false);
    wg_btn->setEnabled(true);
}

void VpnSettingsTab::showFailure(const std::string& message) {
    showDisconnected();
    status_label->setText("vpn/failed"_i18n);
    status_label->setTextColor(nvgRGB(240, 130, 130));
    status_card->setBackgroundColor(nvgRGB(55, 30, 30));
    status_detail->setText(message);
    status_detail->setTextColor(nvgRGB(200, 150, 150));
}

void VpnSettingsTab::connectVPN() {
    if (wgs_is_ready()) {
        showConnected();
        return;
    }

    refreshConfigPath();
    const char* path = wgs_find_config();
    if (!path) {
        showFailure("vpn/wg_config_missing"_i18n);
        return;
    }
    const std::string conf_path = path;

    status_label->setText("vpn/connecting"_i18n);
    status_label->setTextColor(nvgRGB(255, 255, 255));
    status_detail->setText("");
    status_peers->setText("");
    status_card->setBackgroundColor(nvgRGB(60, 65, 75));
    wg_btn->setEnabled(false);

    brls::Dialog* loading = createLoadingDialog("vpn/connecting"_i18n);
    loading->setCancelable(false);
    loading->open();

    brls::async([this, loading, conf_path]() {
        char err[256] = {0};
        int ret = wgs_init_from_file(conf_path.c_str(), err, sizeof(err));
        std::string message = err;
        brls::sync([this, ret, message, loading]() {
            loading->close();
            if (ret == 0) {
                // The proxy is started on demand: when a host is added by
                // IP (Add host) or when a saved VPN host tab is opened.
                showConnected();
            } else {
                showFailure(message);
            }
        });
    });
}

void VpnSettingsTab::disconnectVPN() {
    if (!wgs_is_ready()) {
        showDisconnected();
        return;
    }
    // wgs_shutdown() joins the network threads (proxy, WireGuard,
    // keepalive) — run it off the UI thread or the app freezes.
    wg_btn->setEnabled(false);
    status_label->setText("vpn/disconnecting"_i18n);
    status_label->setTextColor(nvgRGB(255, 255, 255));
    status_card->setBackgroundColor(nvgRGB(60, 65, 75));

    brls::Dialog* loading = createLoadingDialog("vpn/disconnecting"_i18n);
    loading->setCancelable(false);
    loading->open();

    brls::async([this, loading]() {
        wgs_shutdown();
        brls::sync([this, loading]() {
            loading->close();
            showDisconnected();
        });
    });
}
