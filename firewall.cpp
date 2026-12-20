#include "firewall.h"
#include <cstdlib>
#include <iostream>
#include <regex>
#include <sstream>

namespace {
    const std::string GROUP = "FirewallStudentProject";

    bool runPowerShell(const std::string& command) {
        std::string full = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + command + "\"";
        return std::system(full.c_str()) == 0;
    }

    std::string ipRuleName(const std::string& prefix, const std::string& ip) {
        std::string safe = ip;
        for (char& c : safe) if (c == '.') c = '-';
        return "Firewall-" + prefix + "-IP-" + safe;
    }
}

namespace Firewall {
    bool isAdministrator() {
        return std::system("net session >nul 2>&1") == 0;
    }

    bool validIPv4(const std::string& ip) {
        static const std::regex pattern(R"(^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}$)");
        return std::regex_match(ip, pattern);
    }

    bool validPort(int port) { return port >= 1 && port <= 65535; }

    void showStatus() {
        std::cout << "\n--- Windows Defender Firewall status ---\n";
        runPowerShell("Get-NetFirewallProfile | Format-Table Name, Enabled -AutoSize");
    }

    bool blockIP(const std::string& ip) {
        if (!validIPv4(ip)) return false;
        std::string name = ipRuleName("Block", ip);
        std::string cmd = "New-NetFirewallRule -DisplayName '" + name +
            "' -Group '" + GROUP + "' -Direction Inbound -Action Block -RemoteAddress '" + ip +
            "' -Profile Any -Enabled True | Format-List DisplayName,Enabled,Direction,Action";
        return runPowerShell(cmd);
    }

    bool allowIP(const std::string& ip) {
        if (!validIPv4(ip)) return false;
        std::string name = ipRuleName("Allow", ip);
        std::string cmd = "New-NetFirewallRule -DisplayName '" + name +
            "' -Group '" + GROUP + "' -Direction Inbound -Action Allow -RemoteAddress '" + ip +
            "' -Profile Any -Enabled True | Format-List DisplayName,Enabled,Direction,Action";
        return runPowerShell(cmd);
    }

    bool blockTCPPort(int port) {
        if (!validPort(port)) return false;
        std::string name = "Firewall-Block-TCP-Port-" + std::to_string(port);
        std::string cmd = "New-NetFirewallRule -DisplayName '" + name +
            "' -Group '" + GROUP + "' -Direction Inbound -Action Block -Protocol TCP -LocalPort " +
            std::to_string(port) + " -Profile Any -Enabled True | Format-List DisplayName,Enabled,Direction,Action";
        return runPowerShell(cmd);
    }

    void viewProjectRules() {
        std::cout << "\n--- Rules belonging to Firewall project ---\n";
        runPowerShell("Get-NetFirewallRule -Group '" + GROUP +
            "' -ErrorAction SilentlyContinue | Format-Table DisplayName,Enabled,Direction,Action -AutoSize");
    }

    bool deleteProjectRule(const std::string& ruleName) {
        // Restrict deletion to names in this project's namespace.
        if (ruleName.rfind("Firewall-", 0) != 0 || ruleName.find_first_of("'\";`|&<>") != std::string::npos) {
            std::cout << "Rejected: enter an exact Firewall-* rule name without special characters.\n";
            return false;
        }
        std::string cmd = "Remove-NetFirewallRule -DisplayName '" + ruleName +
            "' -Group '" + GROUP + "' -ErrorAction Stop";
        return runPowerShell(cmd);
    }

    bool enableBlockedLogging() {
        std::string cmd =
            "Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogAllowed False "
            "-LogMaxSizeKilobytes 4096 -LogFileName '%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall.log'; "
            "Get-NetFirewallProfile | Format-Table Name,LogBlocked,LogAllowed,LogFileName -AutoSize";
        return runPowerShell(cmd);
    }

    bool addAutomaticBlock(const std::string& ip) {
        if (!validIPv4(ip)) return false;
        std::string name = ipRuleName("AutoBlock", ip);
        std::string cmd = "if (-not (Get-NetFirewallRule -DisplayName '" + name +
            "' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName '" + name +
            "' -Group '" + GROUP + "' -Direction Inbound -Action Block -RemoteAddress '" + ip +
            "' -Profile Any -Enabled True | Out-Null }; Write-Output 'Automatic block rule checked/created.'";
        return runPowerShell(cmd);
    }
}
