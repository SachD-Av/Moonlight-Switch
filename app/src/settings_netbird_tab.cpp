//
//  settings_netbird_tab.cpp — programmatic, no XML
//
//  "VPN" tab. Two ways to bring the in-app tunnel up:
//   - WireGuard: a standard wg-quick configuration file on the SD card
//     (sdmc:/config/moonlight-wireguard/wg0.conf). Nothing is stored in
//     Moonlight's own settings: the private key never leaves that file.
//   - NetBird: management server URL + setup key.
//  Only one tunnel can be active at a time.
//
#include "settings_netbird_tab.hpp"
#include "Settings.hpp"
#include "helper.hpp"
#include "vpn_bridge.h"
#include <borealis.hpp>
#include <borealis/views/scrolling_frame.hpp>
#include <borealis/views/cells/cell_bool.hpp>
#include <borealis/views/cells/cell_detail.hpp>
#include <borealis/views/cells/cell_input.hpp>
#include <borealis/views/header.hpp>

using namespace brls::literals;


NetbirdSettingsTab::NetbirdSettingsTab() {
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
        if (value) connectVPN(Mode::WireGuard);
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

    // ── NetBird ────────────────────────────────────────────────
    brls::Header* header = new brls::Header();
    header->setTitle("NetBird");
    content->addView(header);

    connect_btn = new brls::BooleanCell();
    connect_btn->init("vpn/nb_connect"_i18n, false,
        [this](bool value) {
            if (value) connectVPN(Mode::NetBird);
            else disconnectVPN();
        });
    content->addView(connect_btn);

    server_input = new brls::InputCell();
    server_input->init("vpn/nb_server"_i18n, Settings::instance().netbird_server(),
        [](const std::string& text) {
            Settings::instance().set_netbird_server(text);
            Settings::instance().save();
        },
        "https://netbird.example.com:9443",
        "vpn/nb_server_hint"_i18n,
        256
    );
    content->addView(server_input);

    key_input = new brls::InputCell();
    key_input->init("vpn/nb_key"_i18n, Settings::instance().netbird_key(),
        [](const std::string& text) {
            Settings::instance().set_netbird_key(text);
            Settings::instance().save();
        },
        "",
        "vpn/nb_key_hint"_i18n,
        256
    );
    content->addView(key_input);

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
    if (netbird_is_ready())
        showConnected();
    else
        showDisconnected();

    // Keep the "last handshake" line fresh while the tab is visible.
    status_timer.setCallback([this] {
        if (netbird_is_ready() && netbird_is_static_wg()) {
            char buf[384];
            if (netbird_wg_status(buf, sizeof(buf)) > 0)
                status_peers->setText(buf);
        }
    });
    status_timer.start(2000);
}

NetbirdSettingsTab::~NetbirdSettingsTab() {
    status_timer.stop();
}

brls::View* NetbirdSettingsTab::create() {
    return new NetbirdSettingsTab();
}

void NetbirdSettingsTab::refreshConfigPath() {
    const char* path = netbird_wg_find_config();
    if (path) {
        wg_conf_cell->setDetailText(path);
    } else {
        wg_conf_cell->setDetailText("vpn/wg_config_missing"_i18n);
    }
}

void NetbirdSettingsTab::showDisconnected() {
    status_label->setText("vpn/disconnected"_i18n);
    status_label->setTextColor(nvgRGB(180, 180, 185));
    status_card->setBackgroundColor(nvgRGB(50, 50, 55));
    status_detail->setText("");
    status_detail->setTextColor(nvgRGB(140, 140, 145));
    status_peers->setText("");
    status_peers->setTextColor(nvgRGB(120, 120, 125));
    wg_btn->setOn(false, false);
    connect_btn->setOn(false, false);
    wg_btn->setEnabled(true);
    connect_btn->setEnabled(true);
}

void NetbirdSettingsTab::showConnected() {
    const bool wg = netbird_is_static_wg();
    const char* ip = netbird_get_ip();

    status_label->setText(wg ? "vpn/connected_wg"_i18n : "vpn/connected_nb"_i18n);
    status_label->setTextColor(nvgRGB(130, 220, 140));
    status_card->setBackgroundColor(nvgRGB(30, 55, 40));
    status_detail->setText(ip ? ip : "?");
    status_detail->setTextColor(nvgRGB(180, 200, 185));
    status_peers->setTextColor(nvgRGB(150, 180, 160));
    if (wg) {
        char buf[384];
        netbird_wg_status(buf, sizeof(buf));
        status_peers->setText(buf);
    } else {
        status_peers->setText(std::to_string(netbird_get_peer_count()) + " peers");
    }
    wg_btn->setOn(wg, false);
    connect_btn->setOn(!wg, false);
    wg_btn->setEnabled(true);
    connect_btn->setEnabled(true);
}

void NetbirdSettingsTab::showFailure(const std::string& message) {
    showDisconnected();
    status_label->setText("vpn/failed"_i18n);
    status_label->setTextColor(nvgRGB(240, 130, 130));
    status_card->setBackgroundColor(nvgRGB(55, 30, 30));
    status_detail->setText(message);
    status_detail->setTextColor(nvgRGB(200, 150, 150));
}

void NetbirdSettingsTab::connectVPN(Mode mode) {
    // One tunnel at a time: the other mode has to be switched off first.
    if (netbird_is_ready()) {
        const bool activeIsWg = netbird_is_static_wg();
        if ((mode == Mode::WireGuard) != activeIsWg) {
            showConnected();
            status_peers->setText("vpn/other_active"_i18n);
        }
        return;
    }

    auto& s = Settings::instance();
    if (mode == Mode::NetBird &&
        (s.netbird_server().empty() || s.netbird_key().empty())) {
        showFailure("vpn/nb_missing"_i18n);
        return;
    }

    std::string conf_path;
    if (mode == Mode::WireGuard) {
        refreshConfigPath();
        const char* path = netbird_wg_find_config();
        if (!path) {
            showFailure("vpn/wg_config_missing"_i18n);
            return;
        }
        conf_path = path;
    }

    status_label->setText("vpn/connecting"_i18n);
    status_label->setTextColor(nvgRGB(255, 255, 255));
    status_detail->setText("");
    status_peers->setText("");
    status_card->setBackgroundColor(nvgRGB(60, 65, 75));
    wg_btn->setEnabled(false);
    connect_btn->setEnabled(false);

    brls::Dialog* loading = createLoadingDialog("vpn/connecting"_i18n);
    loading->setCancelable(false);
    loading->open();

    const std::string server = s.netbird_server();
    const std::string key = s.netbird_key();
    brls::async([this, loading, mode, conf_path, server, key]() {
        char err[256] = {0};
        int ret;
        if (mode == Mode::WireGuard)
            ret = netbird_wg_init_from_file(conf_path.c_str(), err, sizeof(err));
        else
            ret = netbird_init(server.c_str(), key.c_str(), err, sizeof(err));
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

void NetbirdSettingsTab::disconnectVPN() {
    if (!netbird_is_ready()) {
        showDisconnected();
        return;
    }
    // netbird_shutdown() joins the network threads (proxy, relay, WG,
    // keepalive) — run it off the UI thread or the app freezes.
    wg_btn->setEnabled(false);
    connect_btn->setEnabled(false);
    status_label->setText("vpn/disconnecting"_i18n);
    status_label->setTextColor(nvgRGB(255, 255, 255));
    status_card->setBackgroundColor(nvgRGB(60, 65, 75));

    brls::Dialog* loading = createLoadingDialog("vpn/disconnecting"_i18n);
    loading->setCancelable(false);
    loading->open();

    brls::async([this, loading]() {
        netbird_shutdown();
        brls::sync([this, loading]() {
            loading->close();
            showDisconnected();
        });
    });
}
