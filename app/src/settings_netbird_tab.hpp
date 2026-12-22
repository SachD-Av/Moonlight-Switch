//
//  settings_netbird_tab.hpp
//
//  "VPN" tab: plain WireGuard (configuration file on the SD card) and
//  NetBird (management server + setup key). Original Switch only.
//
#pragma once

#include <borealis.hpp>
#include <string>

class NetbirdSettingsTab : public brls::Box {
public:
    NetbirdSettingsTab();
    ~NetbirdSettingsTab();
    static brls::View* create();

private:
    enum class Mode { WireGuard, NetBird };

    void connectVPN(Mode mode);
    void disconnectVPN();
    void showDisconnected();
    void showConnected();
    void showFailure(const std::string& message);
    void refreshConfigPath();

    brls::BooleanCell* wg_btn = nullptr;
    brls::DetailCell* wg_conf_cell = nullptr;
    brls::BooleanCell* connect_btn = nullptr;
    brls::InputCell* server_input = nullptr;
    brls::InputCell* key_input = nullptr;
    brls::Box* status_card = nullptr;
    brls::Label* status_label = nullptr;
    brls::Label* status_detail = nullptr;
    brls::Label* status_peers = nullptr;
    brls::RepeatingTimer status_timer;
};
