# freebsd-ble

Bluetooth Low Energy sous FreeBSD en Python pur, et un backend pour
[bleak](https://github.com/hbldh/bleak) qui n'en a pas pour FreeBSD.

Testé sur FreeBSD 15.1 avec un dongle TP-Link UB500 (Realtek RTL8761B) et une
ceinture Polar H10 : fréquence cardiaque, ECG brut à 130 Hz, `polar-python` et
`polar-h10-ecg-viewer` sans modification du code Bluetooth.

## Contenu

- `fbsdble.py` — client BLE autonome, sans dépendance : scan (socket HCI brut),
  connexion (socket L2CAP sur le canal ATT, via `ctypes`), GATT (découverte,
  lecture, écriture, notifications, indications, MTU), chiffrement du lien.
- `bleak_freebsd.py` — backend bleak 3.x au-dessus de `fbsdble`.

## Utilisation

```sh
python3 fbsdble.py scan            # liste les périphériques LE
python3 fbsdble.py dump ADRESSE    # services et caractéristiques
python3 fbsdble.py hr ADRESSE      # fréquence cardiaque en direct
```

Avec bleak, dans un venv :

```sh
pip install bleak
python bleak_freebsd.py --enable   # pose un .pth : bleak choisit ce backend sous FreeBSD
```

Ou explicitement : `BleakScanner(backend=BleakScannerFreeBSD)` et
`BleakClient(device, backend=BleakClientFreeBSD)`.

## À savoir

- **Root** : le HCI brut (scan, chiffrement) est réservé à root. Lancé en simple
  utilisateur, le module relance une copie de lui-même par `doas -n` ; il faut
  donc une règle `doas` sans mot de passe. La connexion et le GATT se font en
  utilisateur.
- **Appairage** : il n'est pas implémenté ici. Appairer avec `lepair`
  ([takawata/FreeBSD-BLE](https://github.com/takawata/FreeBSD-BLE)) et copier le
  bloc `device{…}` qu'il affiche dans `~/.config/fbsdble/bonds.conf` (mode 600).
  Le lien est alors chiffré à chaque connexion. Le H10 l'exige pour l'ECG, pas
  pour la fréquence cardiaque.
- **Un seul programme par périphérique** : deux sockets ATT vers le même
  appareil se volent les réponses.
- **Firmware** : les dongles Realtek demandent le paquet `comms/rtlbt-firmware`.
