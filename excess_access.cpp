#include "itdr.h"
#include <iostream>
#include <queue>

// =====================================================================
// Part C: Privilege Analysis & Simulation (Arooj)
//
// Functions in this file:
//   generateExcessAccessReport - finds access an account was given but does not need
//   whatIfSimulation           - removes one permission edge and shows the effect
//
// The permissions are already assigned by the organization. The goal is
// to catch human oversight: an account that can reach a protected
// resource or endpoint (directly, or through nested groups) that is not
// listed for it in needs.txt.
//
// Depends on: findEntityIndex and findAttackPath (Zark), permMatrix (Moiz).
// When Umaima merges, this goes into itdr_graph.cpp after Part B.
// =====================================================================

// ---------------------------------------------------------------------
// Helpers (static, prefixed so they do not clash with other members)
// ---------------------------------------------------------------------

// Full BFS reachability scan: marks every entity reachable from startIdx.
// Unlike findAttackPath (which stops at the nearest target) this keeps
// going so that ALL reachable protected targets are collected.
static void aroojReachable(int count, int startIdx, bool reachable[]) {
    for (int i = 0; i < MAX_ENTITIES; i++) {
        reachable[i] = false;
    }
    std::queue<int> q;
    reachable[startIdx] = true;
    q.push(startIdx);

    while (!q.empty()) {
        int u = q.front();
        q.pop();
        for (int v = 0; v < count; v++) {
            if (permMatrix[u][v] == 1 && !reachable[v]) {
                reachable[v] = true;
                q.push(v);
            }
        }
    }
}

// True if needs.txt lists targetIdx for this account.
static bool aroojIsNeeded(const std::vector<Need>& needs, int accountIdx, int targetIdx) {
    for (size_t i = 0; i < needs.size(); i++) {
        if (needs[i].accountIdx == accountIdx && needs[i].targetIdx == targetIdx) {
            return true;
        }
    }
    return false;
}

static bool aroojIsProtectedTarget(const Entity& e) {
    return e.isProtected && (e.type == RESOURCE || e.type == ENDPOINT);
}

static bool aroojSamePath(const std::vector<int>& a, const std::vector<int>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

// ---------------------------------------------------------------------
// 1. Excess access report
// ---------------------------------------------------------------------
// For every ACCOUNT: collect all reachable protected resources/endpoints,
// compare with needs, and flag anything not needed as [EXCESS ACCESS].
//
// excessCount : output, one number per entity index (0 for non-accounts).
//               Umaima uses it for the risk score (count * 5).
// printIt     : true prints the full report, false only fills excessCount.
void generateExcessAccessReport(const std::vector<Entity>& entities,
                                const std::vector<Need>& needs,
                                std::vector<int>& excessCount, bool printIt) {
    int n = (int)entities.size();
    excessCount.assign(entities.size(), 0);

    if (printIt) {
        std::cout << "=== EXCESS ACCESS REPORT ===" << std::endl;
    }

    int accountsWithExcess = 0;
    int totalExcess = 0;

    for (int a = 0; a < n; a++) {
        if (entities[a].type != ACCOUNT) continue;

        bool reachable[MAX_ENTITIES];
        aroojReachable(n, a, reachable);

        int reachedProtected = 0;
        int excess = 0;

        if (printIt) {
            std::cout << entities[a].id << " (" << entities[a].name << ")" << std::endl;
        }

        for (int t = 0; t < n; t++) {
            if (t == a || !reachable[t]) continue;
            if (!aroojIsProtectedTarget(entities[t])) continue;

            reachedProtected++;
            if (aroojIsNeeded(needs, a, t)) {
                if (printIt) {
                    std::cout << "   [OK] " << entities[t].id << " " << entities[t].name
                              << " (listed in needs)" << std::endl;
                }
            } else {
                excess++;
                if (printIt) {
                    std::cout << "   [EXCESS ACCESS] " << entities[t].id << " " << entities[t].name
                              << " (reachable but not in needs)" << std::endl;
                }
            }
        }

        excessCount[a] = excess;
        totalExcess += excess;
        if (excess > 0) accountsWithExcess++;

        if (printIt) {
            if (reachedProtected == 0) {
                std::cout << "   reaches no protected targets" << std::endl;
            }
            std::cout << "   Excess count: " << excess << std::endl;
        }
    }

    if (printIt) {
        std::cout << "Summary: " << accountsWithExcess << " account(s) with excess access, "
                  << totalExcess << " excess target(s) in total." << std::endl;
    }
}

// ---------------------------------------------------------------------
// 2. What-if simulation
// ---------------------------------------------------------------------
// Asks for FromID and ToID, temporarily removes that edge from
// permMatrix, re-runs the excess report, compares before and after,
// then puts the matrix value back.
void whatIfSimulation(const std::vector<Entity>& entities, const std::vector<Need>& needs) {
    std::string fromName;
    std::string toName;

    std::cout << "What-if: remove one permission edge." << std::endl;
    std::cout << "Enter FromID (id or name): ";
    if (!(std::cin >> fromName)) {
        std::cin.clear();
        std::cin.ignore(10000, '\n');
        std::cout << "Invalid input. Simulation cancelled." << std::endl;
        return;
    }
    std::cout << "Enter ToID (id or name): ";
    if (!(std::cin >> toName)) {
        std::cin.clear();
        std::cin.ignore(10000, '\n');
        std::cout << "Invalid input. Simulation cancelled." << std::endl;
        return;
    }

    int u = findEntityIndex(entities, fromName);
    int v = findEntityIndex(entities, toName);
    if (u == NOT_FOUND) {
        std::cout << "Entity '" << fromName << "' not found. Simulation cancelled." << std::endl;
        return;
    }
    if (v == NOT_FOUND) {
        std::cout << "Entity '" << toName << "' not found. Simulation cancelled." << std::endl;
        return;
    }
    if (permMatrix[u][v] != 1) {
        std::cout << "There is no direct permission from " << entities[u].id << " to "
                  << entities[v].id << ". Nothing to simulate." << std::endl;
        return;
    }

    int n = (int)entities.size();

    // ---- state BEFORE the change (silent) ----
    std::vector<int> excessBefore;
    generateExcessAccessReport(entities, needs, excessBefore, false);
    std::vector< std::vector<int> > pathBefore(entities.size());
    std::vector<bool> foundBefore(entities.size(), false);
    for (int a = 0; a < n; a++) {
        if (entities[a].type == ACCOUNT) {
            foundBefore[a] = findAttackPath(entities, a, pathBefore[a], false);
        }
    }

    // ---- apply the change temporarily ----
    int originalValue = permMatrix[u][v];
    permMatrix[u][v] = 0;

    std::cout << "\nSimulating removal of " << entities[u].id << " (" << entities[u].name
              << ") -> " << entities[v].id << " (" << entities[v].name << ")\n" << std::endl;

    // ---- state AFTER the change ----
    std::vector<int> excessAfter;
    generateExcessAccessReport(entities, needs, excessAfter, true);
    std::vector< std::vector<int> > pathAfter(entities.size());
    std::vector<bool> foundAfter(entities.size(), false);
    for (int a = 0; a < n; a++) {
        if (entities[a].type == ACCOUNT) {
            foundAfter[a] = findAttackPath(entities, a, pathAfter[a], false);
        }
    }

    // ---- restore the original matrix value (always) ----
    permMatrix[u][v] = originalValue;

    // ---- before / after comparison ----
    std::cout << "\n=== WHAT-IF COMPARISON ===" << std::endl;
    int broken = 0;
    for (int a = 0; a < n; a++) {
        if (entities[a].type != ACCOUNT) continue;

        std::cout << entities[a].id << " (" << entities[a].name << "): excess "
                  << excessBefore[a] << " -> " << excessAfter[a] << ", attack path: ";
        if (foundBefore[a] && !foundAfter[a]) {
            std::cout << "BROKEN (no path to any protected target remains)";
            broken++;
        } else if (foundBefore[a] && foundAfter[a] && !aroojSamePath(pathBefore[a], pathAfter[a])) {
            std::cout << "REROUTED (nearest path changed)";
        } else if (foundBefore[a]) {
            std::cout << "unchanged";
        } else {
            std::cout << "none before and after";
        }
        std::cout << std::endl;
    }
    std::cout << broken << " attack route(s) fully broken. The original permission has been restored."
              << std::endl;
}
