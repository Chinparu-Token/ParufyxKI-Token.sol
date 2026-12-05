# ParufixKI-Token.sol
PARUFYX – ERC20-Governance-Token (ERC20Votes) mit Timelock-Governor auf Basis von OpenZeppelin v5
ParufixKI-Token.sol
├── README.md                  (Hauptseite, kurz)
├── contracts
├── reference
└── docs
    └── SICHERHEIT.md          (ausführliche Sicherheitsanalyse)
    # PARUFYX KI Token (KIT)

Nutzungs-Token auf der BNB Smart Chain: Zugang und Bezahlung für KI-Dienste
und für Lizenzen des quantensicheren PQGuard-Moduls. Feste Menge, kein Nachmint,
keine Rendite.

## Aufbau
- contracts/KIToken.sol: der Token (KIT)
- contracts/PQGuardHub.sol: Hub mit Lizenzen und Post-Quanten-Signaturprüfung
- contracts/PQGuarded.sol: Basis-Contract für Projekte
- contracts/ExampleGuarded.sol: Beispiel
- contracts/IPQGuardHub.sol: Interface
- reference/: Python-Werkzeuge für Schlüssel und Signaturen
- docs/SICHERHEIT.md: Sicherheitsanalyse und Restrisiken

## Status
Prototyp, nicht auditiert. Nicht mit echtem Geld verwenden.
