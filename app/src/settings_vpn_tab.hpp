//
//  settings_vpn_tab.hpp
//
//  "VPN" tab: in-app WireGuard tunnel driven by a standard configuration
//  file on the SD card. Original Switch only.
//
#pragma once

#include <borealis.hpp>
#include <string>

class VpnSettingsTab : public brls::Box {
public:
    VpnSettingsTab();
    ~VpnSettingsTab();
    static brls::View* create();

private:
    void connectVPN();
    void disconnectVPN();
    void showDisconnected();
    void showConnected();
    void showFailure(const std::string& message);
    void refreshConfigPath();

    brls::BooleanCell* wg_btn = nullptr;
    brls::DetailCell* wg_conf_cell = nullptr;
    brls::Box* status_card = nullptr;
    brls::Label* status_label = nullptr;
    brls::Label* status_detail = nullptr;
    brls::Label* status_peers = nullptr;
    brls::RepeatingTimer status_timer;
};
