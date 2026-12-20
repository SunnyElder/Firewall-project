#include "firewall.h"
#include "monitoring.h"
#include "detection.h"
#include "logging.h"
#include "automatic_blocking.h"

#include <iostream>
#include <limits>

static void clearInput() {
    std::cin.clear();
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
}

int main() {
    if (!Firewall::isAdministrator()) {
        std::cout << "\n[!] Please close this window and reopen Command Prompt or VS Code as Administrator.\n";
        std::cout << "    Firewall rules and logging configuration require administrator privileges.\n";
        return 1;
    }

    Logging::ensureLogDirectory();
    Detection::Config config;

    while (true) {
        std::cout << "\n========== FIREWALL - WINDOWS C++ ==========\n"
                  << "1. Check Windows Firewall status\n"
                  << "2. Block an IPv4 address\n"
                  << "3. Allow an IPv4 address (create allow rule)\n"
                  << "4. Block an inbound TCP port\n"
                  << "5. View this project's firewall rules\n"
                  << "6. Delete one of this project's firewall rules\n"
                  << "7. Enable Windows Firewall blocked-packet logging\n"
                  << "8. Show recent firewall log entries\n"
                  << "9. Scan logs for repeated blocked attempts\n"
                  << "10. Run continuous monitoring and automatic blocking\n"
                  << "11. View application security log\n"
                  << "12. Exit\n"
                  << "Select an option: ";

        int choice;
        if (!(std::cin >> choice)) {
            clearInput();
            std::cout << "Invalid input. Enter a number from 1 to 12.\n";
            continue;
        }

        std::string ip, label;
        int port = 0;

        switch (choice) {
        case 1:
            Firewall::showStatus();
            break;
        case 2:
            std::cout << "IPv4 address to block: ";
            std::cin >> ip;
            if (!Firewall::validIPv4(ip)) {
                std::cout << "Invalid IPv4 address.\n";
                break;
            }
            if (Firewall::blockIP(ip)) Logging::writeEvent("MANUAL_BLOCK", ip, "IP address blocked by administrator");
            break;
        case 3:
            std::cout << "IPv4 address to allow: ";
            std::cin >> ip;
            if (!Firewall::validIPv4(ip)) {
                std::cout << "Invalid IPv4 address.\n";
                break;
            }
            if (Firewall::allowIP(ip)) Logging::writeEvent("MANUAL_ALLOW", ip, "Allow rule created; explicit block rules may still take precedence");
            break;
        case 4:
            std::cout << "Inbound TCP port to block (1-65535): ";
            if (!(std::cin >> port)) { clearInput(); std::cout << "Invalid port.\n"; break; }
            if (!Firewall::validPort(port)) { std::cout << "Port must be between 1 and 65535.\n"; break; }
            if (Firewall::blockTCPPort(port)) Logging::writeEvent("PORT_BLOCK", "-", "Inbound TCP port " + std::to_string(port) + " blocked");
            break;
        case 5:
            Firewall::viewProjectRules();
            break;
        case 6:
            std::cout << "Enter exact rule name shown in the list (e.g. Firewall-Block-IP-192.168.56.20): ";
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::getline(std::cin, label);
            if (Firewall::deleteProjectRule(label)) Logging::writeEvent("RULE_DELETE", "-", "Deleted rule: " + label);
            break;
        case 7:
            if (Firewall::enableBlockedLogging()) {
                Logging::writeEvent("LOGGING_ENABLED", "-", "Windows Firewall blocked-packet logging enabled");
                std::cout << "Logging configured. Generate test traffic from Kali, then inspect the log.\n";
            }
            break;
        case 8:
            Monitoring::showRecentEntries(20);
            break;
        case 9:
            Detection::scanOnce(config);
            break;
        case 10:
            AutomaticBlocking::run(config);
            break;
        case 11:
            Logging::showApplicationLog(30);
            break;
        case 12:
            std::cout << "Exiting Firewall.\n";
            return 0;
        default:
            std::cout << "Choose a number from 1 to 12.\n";
        }
    }
}
