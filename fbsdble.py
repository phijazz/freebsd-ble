#!/usr/bin/env python3
"""fbsdble : client Bluetooth LE (scan + GATT) pour FreeBSD, en Python pur.

S'appuie sur la pile netgraph du noyau :
  - scan      : socket HCI brut sur le nœud ubtNhci (demande root) ;
  - connexion : socket L2CAP SEQPACKET sur le canal fixe ATT (CID 4) ;
  - GATT      : implémenté ici au-dessus d'ATT (découverte, lecture,
                écriture, notifications, indications, MTU).

Usage en ligne de commande :
  fbsdble.py scan [secondes]
  fbsdble.py dump ADRESSE          liste services et caractéristiques
  fbsdble.py hr   ADRESSE          fréquence cardiaque en direct (0x2A37)
Ajouter --random si le périphérique utilise une adresse aléatoire.
"""

import asyncio
import ctypes
import errno
import json
import os
import re
import socket
import struct
import sys
import uuid as _uuid
from dataclasses import dataclass, field

_libc = ctypes.CDLL(None, use_errno=True)

AF_BLUETOOTH = 36
BTPROTO_HCI = 134
BTPROTO_L2CAP = 135
SOL_HCI_RAW, SO_HCI_RAW_FILTER = 0x0802, 1
SOL_L2CAP, SO_L2CAP_IMTU = 0x1609, 1
ATT_CID = 4
BDADDR_LE_PUBLIC, BDADDR_LE_RANDOM = 1, 2

BASE_UUID = "0000%04x-0000-1000-8000-00805f9b34fb"
BONDS = os.path.expanduser("~/.config/fbsdble/bonds.conf")


def _helper_cmd(*args: str) -> list[str]:
    """Commande relançant ce module en root (doas sans mot de passe) pour le HCI brut."""
    return ["doas", "-n", sys.executable, "-B", os.path.abspath(__file__), "_helper", *args]


def uuid16(n: int) -> str:
    return BASE_UUID % n


def norm_uuid(u) -> str:
    if isinstance(u, int):
        return uuid16(u)
    u = str(u).lower()
    return uuid16(int(u, 16)) if len(u) == 4 else u


def _uuid_from_wire(b: bytes) -> str:
    if len(b) == 2:
        return uuid16(struct.unpack("<H", b)[0])
    return str(_uuid.UUID(bytes=bytes(reversed(b))))


def _uuid_to_wire(u: str) -> bytes:
    u = norm_uuid(u)
    if u.startswith("0000") and u.endswith("-0000-1000-8000-00805f9b34fb"):
        return struct.pack("<H", int(u[4:8], 16))
    return bytes(reversed(_uuid.UUID(u).bytes))


def _bdaddr(text: str) -> bytes:
    """« 24:ac:… » -> 6 octets dans l'ordre du fil (poids faible d'abord)."""
    parts = bytes(int(x, 16) for x in text.split(":"))
    if len(parts) != 6:
        raise ValueError(f"adresse Bluetooth invalide : {text}")
    return bytes(reversed(parts))


def _bdaddr_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in reversed(b))


def _check(rc: int, what: str, ok=()):
    if rc != 0:
        e = ctypes.get_errno()
        if e not in ok:
            raise OSError(e, f"{what} : {os.strerror(e)}")


# ---------------------------------------------------------------- scan (HCI)

@dataclass
class Advertisement:
    address: str
    random: bool
    rssi: int
    name: str | None = None
    services: list[str] = field(default_factory=list)
    manufacturer: dict[int, bytes] = field(default_factory=dict)
    service_data: dict[str, bytes] = field(default_factory=dict)
    tx_power: int | None = None

    def merge(self, other: "Advertisement"):
        self.rssi = other.rssi
        self.name = other.name or self.name
        for s in other.services:
            if s not in self.services:
                self.services.append(s)
        self.manufacturer.update(other.manufacturer)
        self.service_data.update(other.service_data)
        if other.tx_power is not None:
            self.tx_power = other.tx_power

    def to_json(self) -> str:
        return json.dumps({
            "address": self.address, "random": self.random, "rssi": self.rssi,
            "name": self.name, "services": self.services, "tx_power": self.tx_power,
            "manufacturer": {str(k): v.hex() for k, v in self.manufacturer.items()},
            "service_data": {k: v.hex() for k, v in self.service_data.items()}})

    @classmethod
    def from_json(cls, line: str) -> "Advertisement":
        d = json.loads(line)
        return cls(d["address"], d["random"], d["rssi"], d["name"], d["services"],
                   {int(k): bytes.fromhex(v) for k, v in d["manufacturer"].items()},
                   {k: bytes.fromhex(v) for k, v in d["service_data"].items()}, d["tx_power"])


def _parse_ad(data: bytes, adv: Advertisement):
    i = 0
    while i + 1 < len(data):
        ln = data[i]
        if ln == 0 or i + 1 + ln > len(data):
            break
        typ, val = data[i + 1], data[i + 2:i + 1 + ln]
        if typ in (0x08, 0x09):
            adv.name = val.decode("utf-8", "replace")
        elif typ in (0x02, 0x03):
            adv.services += [_uuid_from_wire(val[j:j + 2]) for j in range(0, len(val) - 1, 2)]
        elif typ in (0x06, 0x07):
            adv.services += [_uuid_from_wire(val[j:j + 16]) for j in range(0, len(val) - 15, 16)]
        elif typ == 0xFF and len(val) >= 2:
            adv.manufacturer[struct.unpack("<H", val[:2])[0]] = val[2:]
        elif typ == 0x16 and len(val) >= 2:
            adv.service_data[_uuid_from_wire(val[:2])] = val[2:]
        elif typ == 0x21 and len(val) >= 16:
            adv.service_data[_uuid_from_wire(val[:16])] = val[16:]
        elif typ == 0x0A and len(val) >= 1:
            adv.tx_power = struct.unpack("b", val[:1])[0]
        i += 1 + ln


class Scanner:
    """Scan LE actif via un socket HCI brut.

    Le HCI brut demande root : lancé en simple utilisateur, le scan est délégué
    à une copie de ce module relancée par doas, qui renvoie les annonces en JSON.
    """

    def __init__(self, node: str = "ubt0hci"):
        self.node = node
        self.sock = None
        self.found: dict[str, Advertisement] = {}
        self.callback = None
        self._done: asyncio.Future | None = None
        self._proc = None
        self._pump_task = None

    def _open(self):
        s = _hci_socket(self.node)
        # Filtre : paquets « événement », événements Command Complete/Status et LE.
        pkt, evt = struct.unpack("<QQ", s.getsockopt(SOL_HCI_RAW, SO_HCI_RAW_FILTER, 16))
        pkt |= 1 << (0x04 - 1)
        evt |= (1 << (0x0E - 1)) | (1 << (0x0F - 1)) | (1 << (0x3E - 1))
        s.setsockopt(SOL_HCI_RAW, SO_HCI_RAW_FILTER, struct.pack("<QQ", pkt, evt))
        s.setblocking(False)
        self.sock = s

    async def _cmd(self, ogf: int, ocf: int, params: bytes = b""):
        """Envoie une commande HCI et attend son Command Complete/Status."""
        self._done = asyncio.get_running_loop().create_future()
        self.sock.send(struct.pack("<BHB", 0x01, (ogf << 10) | ocf, len(params)) + params)
        try:
            await asyncio.wait_for(self._done, 2.0)
        except asyncio.TimeoutError:
            pass
        finally:
            self._done = None

    def _on_readable(self):
        try:
            pkt = self.sock.recv(512)
        except (BlockingIOError, InterruptedError):
            return
        if len(pkt) >= 2 and pkt[0] == 0x04 and pkt[1] in (0x0E, 0x0F):
            if self._done and not self._done.done():
                self._done.set_result(None)
            return
        if len(pkt) < 5 or pkt[0] != 0x04 or pkt[1] != 0x3E or pkt[3] != 0x02:
            return
        n, p = pkt[4], 5
        for _ in range(n):
            if p + 9 > len(pkt):
                break
            addr_type, addr, dlen = pkt[p + 1], pkt[p + 2:p + 8], pkt[p + 8]
            data = pkt[p + 9:p + 9 + dlen]
            p += 9 + dlen
            rssi = struct.unpack("b", pkt[p:p + 1])[0] if p < len(pkt) else 0
            p += 1
            adv = Advertisement(_bdaddr_str(addr), addr_type == 1, rssi)
            _parse_ad(data, adv)
            self._deliver(adv)

    def _deliver(self, adv: Advertisement):
        known = self.found.get(adv.address)
        if known:
            known.merge(adv)
            adv = known
        else:
            self.found[adv.address] = adv
        if self.callback:
            self.callback(adv)

    async def _pump(self):
        async for line in self._proc.stdout:
            try:
                self._deliver(Advertisement.from_json(line.decode()))
            except (ValueError, KeyError):
                pass

    async def start(self, callback=None):
        self.callback = callback
        self.found = {}
        if os.geteuid() != 0:
            pipe = asyncio.subprocess.PIPE
            self._proc = await asyncio.create_subprocess_exec(
                *_helper_cmd("scan", self.node), stdin=pipe, stdout=pipe, stderr=pipe)
            self._pump_task = asyncio.create_task(self._pump())
            await asyncio.sleep(0.3)
            if self._proc.returncode not in (None, 0):
                msg = (await self._proc.stderr.read()).decode().strip().splitlines()
                self._proc = None
                raise PermissionError("scan LE impossible : " + (msg[-1] if msg else "doas a refusé"))
            return
        self._open()
        loop = asyncio.get_running_loop()
        loop.add_reader(self.sock, self._on_readable)
        await self._cmd(0x03, 0x6D, bytes([1, 0]))                 # LE host supported
        await self._cmd(0x08, 0x01, struct.pack("<Q", 0x1F))        # LE event mask
        await self._cmd(0x08, 0x0B, struct.pack("<BHHBB", 1, 0x0060, 0x0030, 0, 0))
        await self._cmd(0x08, 0x0C, bytes([1, 0]))                 # scan on, doublons gardés

    async def stop(self):
        if self._proc:
            proc, self._proc = self._proc, None
            proc.stdin.close()                   # fin d'entrée = arrêt demandé à l'assistant root
            try:
                await asyncio.wait_for(proc.wait(), 5.0)
            except asyncio.TimeoutError:
                pass
            if self._pump_task:
                self._pump_task.cancel()
                self._pump_task = None
        if self.sock:
            await self._cmd(0x08, 0x0C, bytes([0, 0]))
            asyncio.get_running_loop().remove_reader(self.sock)
            self.sock.close()
            self.sock = None

    async def find(self, predicate, timeout: float = 20.0):
        fut = asyncio.get_running_loop().create_future()

        def cb(adv):
            if not fut.done() and predicate(adv):
                fut.set_result(adv)

        await self.start(cb)
        try:
            return await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            return None
        finally:
            await self.stop()


# ----------------------------------------------------- chiffrement du lien (HCI)

def _hci_socket(node: str) -> socket.socket:
    if os.geteuid() != 0:
        raise PermissionError("les commandes HCI passent par un socket brut : à lancer en root (doas)")
    s = socket.socket(AF_BLUETOOTH, socket.SOCK_RAW, BTPROTO_HCI)
    sa = struct.pack("BB32s", 34, AF_BLUETOOTH, node.encode())
    _check(_libc.bind(s.fileno(), sa, len(sa)), f"bind {node}")
    _check(_libc.connect(s.fileno(), sa, len(sa)), f"connect {node}")
    return s


def connection_handle(address: str, node: str = "ubt0hci") -> int | None:
    """Handle HCI de la connexion ouverte vers `address` (None si aucune)."""
    s = _hci_socket(node)
    try:
        n = 16
        buf = ctypes.create_string_buffer(20 * n)
        req = ctypes.create_string_buffer(struct.pack("<I4xQ", n, ctypes.addressof(buf)))
        ioc = 0xC0000000 | (16 << 16) | (ord("b") << 8) | 111     # SIOC_HCI_RAW_NODE_GET_CON_LIST
        _check(_libc.ioctl(s.fileno(), ctypes.c_ulong(ioc), req), "liste des connexions HCI")
        count = struct.unpack_from("<I", req.raw)[0]
        want = _bdaddr(address)
        for i in range(min(count, n)):
            handle, bd = struct.unpack_from("<H6s", buf.raw, 20 * i + 12)
            if bd == want:
                return handle
        return None
    finally:
        s.close()


async def encrypt_link(address: str, ediv: int, rand: int, ltk: bytes,
                       node: str = "ubt0hci", timeout: float = 10.0) -> None:
    """Chiffre une connexion LE déjà ouverte avec une clé issue d'un appairage.

    `ltk` est donné dans l'ordre du fil (celui qu'affiche lepair). Demande root.
    """
    if os.geteuid() != 0:
        pipe = asyncio.subprocess.PIPE
        proc = await asyncio.create_subprocess_exec(
            *_helper_cmd("encrypt", address, node), stdin=pipe, stdout=pipe, stderr=pipe)
        _out, err = await proc.communicate(f"{ediv} {rand} {bytes(ltk).hex()}\n".encode())
        if proc.returncode != 0:
            msg = err.decode().strip().splitlines()
            raise OSError("chiffrement du lien impossible : " + (msg[-1] if msg else "doas a refusé"))
        return
    handle = connection_handle(address, node)
    if handle is None:
        raise ConnectionError(f"aucune connexion HCI ouverte vers {address}")
    s = _hci_socket(node)
    loop = asyncio.get_running_loop()
    done = loop.create_future()
    try:
        pkt, evt = struct.unpack("<QQ", s.getsockopt(SOL_HCI_RAW, SO_HCI_RAW_FILTER, 16))
        pkt |= 1 << (0x04 - 1)
        evt |= (1 << (0x08 - 1)) | (1 << (0x0F - 1))          # Encryption Change, Command Status
        s.setsockopt(SOL_HCI_RAW, SO_HCI_RAW_FILTER, struct.pack("<QQ", pkt, evt))
        s.setblocking(False)

        def readable():
            try:
                p = s.recv(64)
            except (BlockingIOError, InterruptedError):
                return
            if done.done() or len(p) < 4 or p[0] != 0x04:
                return
            if p[1] == 0x0F and len(p) >= 7 and p[3] != 0 and p[5:7] == b"\x19\x20":
                done.set_exception(OSError(f"chiffrement refusé par le contrôleur (statut 0x{p[3]:02x})"))
            elif p[1] == 0x08 and len(p) >= 7 and struct.unpack("<H", p[4:6])[0] == handle:
                if p[3] == 0 and p[6]:
                    done.set_result(None)
                else:
                    done.set_exception(OSError(f"chiffrement échoué (statut 0x{p[3]:02x})"))

        loop.add_reader(s, readable)
        params = struct.pack("<HQH16s", handle, rand, ediv, bytes(ltk))
        s.send(struct.pack("<BHB", 0x01, (0x08 << 10) | 0x19, len(params)) + params)
        await asyncio.wait_for(done, timeout)
    finally:
        loop.remove_reader(s)
        s.close()


def load_bond(address: str, path: str = BONDS) -> tuple[int, int, bytes] | None:
    """Clé d'appairage enregistrée pour `address`, ou None."""
    try:
        return read_bond(path, address)
    except (OSError, KeyError):
        return None


def load_bond_any(path: str = BONDS) -> str | None:
    """Contenu du fichier des clés s'il en contient au moins une, sinon None."""
    try:
        text = open(path).read()
    except OSError:
        return None
    return text if "device" in text else None


def save_bond(block: str, path: str = BONDS) -> None:
    """Ajoute un bloc device{…} (sortie de lepair) au fichier des clés, lisible par soi seul."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(block.rstrip() + "\n")


def read_bond(path: str, address: str) -> tuple[int, int, bytes]:
    """Lit (ediv, rand, ltk) pour `address` dans un fichier au format hcsecd.conf/lepair."""
    text = open(path).read()
    for block in re.findall(r"device\s*\{(.*?)\}", text, re.S):
        m = re.search(r"bdaddr\s+([0-9a-fA-F:]+)", block)
        if not m or m.group(1).lower() != address.lower():
            continue
        ediv = int(re.search(r"ediv\s+(0x[0-9a-fA-F]+)", block).group(1), 16)
        rand = int(re.search(r"rand\s+(0x[0-9a-fA-F]+)", block).group(1), 16)
        key = bytes.fromhex(re.search(r"key\s+0x([0-9a-fA-F]{32})", block).group(1))
        return ediv, rand, key
    raise KeyError(f"pas de clé pour {address} dans {path}")


# ------------------------------------------------------------------ ATT/GATT

class ATTError(Exception):
    NAMES = {0x01: "handle invalide", 0x02: "lecture interdite", 0x03: "écriture interdite",
             0x05: "authentification insuffisante", 0x06: "requête non gérée",
             0x0A: "attribut introuvable", 0x0F: "chiffrement insuffisant"}

    def __init__(self, req: int, handle: int, code: int):
        self.req, self.handle, self.code = req, handle, code
        super().__init__(f"erreur ATT 0x{code:02x} ({self.NAMES.get(code, '?')}) "
                         f"sur la requête 0x{req:02x}, handle 0x{handle:04x}")


@dataclass
class Descriptor:
    handle: int
    uuid: str


@dataclass
class Characteristic:
    handle: int            # déclaration
    value_handle: int
    properties: int
    uuid: str
    end_handle: int = 0
    descriptors: list[Descriptor] = field(default_factory=list)

    PROPS = ((0x01, "broadcast"), (0x02, "read"), (0x04, "write-without-response"),
             (0x08, "write"), (0x10, "notify"), (0x20, "indicate"),
             (0x40, "authenticated-signed-writes"), (0x80, "extended-properties"))

    @property
    def property_names(self) -> list[str]:
        return [n for bit, n in self.PROPS if self.properties & bit]

    @property
    def cccd(self) -> int | None:
        return next((d.handle for d in self.descriptors if d.uuid == uuid16(0x2902)), None)


@dataclass
class Service:
    start: int
    end: int
    uuid: str
    characteristics: list[Characteristic] = field(default_factory=list)


class Client:
    """Client GATT sur un socket L2CAP/ATT FreeBSD."""

    def __init__(self, address: str, random: bool = False, timeout: float = 20.0):
        self.address, self.random, self.timeout = address, random, timeout
        self.sock = None
        self.mtu = 23
        self.services: list[Service] = []
        self._pending: asyncio.Future | None = None
        self._lock = asyncio.Lock()
        self._notify: dict[int, callable] = {}
        self.on_disconnect = None
        self.encrypted = False

    # -- transport
    async def encrypt(self, bond: tuple[int, int, bytes] | None = None):
        """Chiffre le lien avec la clé d'appairage (celle du fichier des clés par défaut)."""
        bond = bond or load_bond(self.address)
        if bond is None:
            raise KeyError(f"{self.address} n'est pas appairé (aucune clé dans {BONDS})")
        await encrypt_link(self.address, *bond)
        self.encrypted = True

    async def connect(self, discover: bool = True, mtu: int = 247, encrypt: bool | None = None):
        """Ouvre la connexion. `encrypt` : None = chiffrer si une clé est connue."""
        loop = asyncio.get_running_loop()
        s = socket.socket(AF_BLUETOOTH, socket.SOCK_SEQPACKET, BTPROTO_L2CAP)
        s.setblocking(False)
        sa = struct.pack("<BBH6sHBx", 14, AF_BLUETOOTH, 0, _bdaddr(self.address), ATT_CID,
                         BDADDR_LE_RANDOM if self.random else BDADDR_LE_PUBLIC)
        rc = _libc.connect(s.fileno(), sa, len(sa))
        if rc != 0:
            e = ctypes.get_errno()
            if e != errno.EINPROGRESS:
                s.close()
                raise OSError(e, f"connexion à {self.address} : {os.strerror(e)}")
            done = loop.create_future()
            loop.add_writer(s, lambda: done.done() or done.set_result(None))
            try:
                await asyncio.wait_for(done, self.timeout)
            except asyncio.TimeoutError:
                s.close()
                raise TimeoutError(f"pas de réponse de {self.address}") from None
            finally:
                loop.remove_writer(s)
            e = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if e:
                s.close()
                raise OSError(e, f"connexion à {self.address} : {os.strerror(e)}")
        self.sock = s
        self.encrypted = False
        loop.add_reader(s, self._on_readable)
        if encrypt or (encrypt is None and load_bond(self.address)):
            try:
                await self.encrypt()
            except BaseException:
                await self.disconnect()
                raise
        if mtu > 23:
            try:
                rsp = await self._request(struct.pack("<BH", 0x02, mtu))
                self.mtu = min(mtu, struct.unpack("<H", rsp[1:3])[0])
            except ATTError:
                pass
        if discover:
            await self.discover()
        return self

    async def disconnect(self):
        if self.sock:
            asyncio.get_running_loop().remove_reader(self.sock)
            self.sock.close()
            self.sock = None

    async def __aenter__(self):
        return await self.connect()

    async def __aexit__(self, *exc):
        await self.disconnect()

    @property
    def is_connected(self) -> bool:
        return self.sock is not None

    def _lost(self):
        if self.sock:
            asyncio.get_running_loop().remove_reader(self.sock)
            self.sock.close()
            self.sock = None
        if self._pending and not self._pending.done():
            self._pending.set_exception(ConnectionError("connexion perdue"))
        if self.on_disconnect:
            self.on_disconnect(self)

    def _on_readable(self):
        try:
            pdu = self.sock.recv(1024)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            return self._lost()
        if not pdu:
            return self._lost()
        op = pdu[0]
        if op in (0x1B, 0x1D):                       # notification / indication
            handle = struct.unpack("<H", pdu[1:3])[0]
            if op == 0x1D:
                self.sock.send(b"\x1e")
            cb = self._notify.get(handle)
            if cb:
                cb(handle, bytes(pdu[3:]))
        elif op == 0x02:                             # le périphérique propose un MTU
            self.sock.send(struct.pack("<BH", 0x03, max(self.mtu, 23)))
        elif op & 1 or op == 0x01:                   # réponse (codes impairs) ou erreur
            if self._pending and not self._pending.done():
                self._pending.set_result(bytes(pdu))
        elif not op & 0x40:                          # requête du serveur non gérée
            self.sock.send(struct.pack("<BBHB", 0x01, op, 0, 0x06))

    async def _request(self, pdu: bytes) -> bytes:
        if not self.sock:
            raise ConnectionError("non connecté")
        async with self._lock:
            self._pending = asyncio.get_running_loop().create_future()
            self.sock.send(pdu)
            try:
                rsp = await asyncio.wait_for(self._pending, 30.0)
            finally:
                self._pending = None
        if rsp[0] == 0x01:
            raise ATTError(rsp[1], struct.unpack("<H", rsp[2:4])[0], rsp[4])
        return rsp

    # -- découverte
    async def discover(self):
        self.services = []
        start = 1
        while start <= 0xFFFF:
            try:
                rsp = await self._request(struct.pack("<BHHH", 0x10, start, 0xFFFF, 0x2800))
            except ATTError as e:
                if e.code == 0x0A:
                    break
                raise
            ln = rsp[1]
            for i in range(2, len(rsp) - ln + 1, ln):
                s, e = struct.unpack("<HH", rsp[i:i + 4])
                self.services.append(Service(s, e, _uuid_from_wire(rsp[i + 4:i + ln])))
            start = self.services[-1].end + 1
        for svc in self.services:
            await self._discover_chars(svc)
        return self.services

    async def _discover_chars(self, svc: Service):
        start = svc.start
        while start <= svc.end:
            try:
                rsp = await self._request(struct.pack("<BHHH", 0x08, start, svc.end, 0x2803))
            except ATTError as e:
                if e.code == 0x0A:
                    break
                raise
            ln = rsp[1]
            for i in range(2, len(rsp) - ln + 1, ln):
                h, props, vh = struct.unpack("<HBH", rsp[i:i + 5])
                svc.characteristics.append(
                    Characteristic(h, vh, props, _uuid_from_wire(rsp[i + 5:i + ln])))
            start = svc.characteristics[-1].handle + 1
        chars = svc.characteristics
        for n, c in enumerate(chars):
            c.end_handle = chars[n + 1].handle - 1 if n + 1 < len(chars) else svc.end
            start = c.value_handle + 1
            while start <= c.end_handle:
                try:
                    rsp = await self._request(struct.pack("<BHH", 0x04, start, c.end_handle))
                except ATTError as e:
                    if e.code == 0x0A:
                        break
                    raise
                step = 4 if rsp[1] == 1 else 18
                for i in range(2, len(rsp) - step + 1, step):
                    h = struct.unpack("<H", rsp[i:i + 2])[0]
                    c.descriptors.append(Descriptor(h, _uuid_from_wire(rsp[i + 2:i + step])))
                    start = h + 1

    def characteristic(self, uuid) -> Characteristic:
        u = norm_uuid(uuid)
        for svc in self.services:
            for c in svc.characteristics:
                if c.uuid == u:
                    return c
        raise KeyError(f"caractéristique {u} absente")

    def _handle(self, target) -> int:
        if isinstance(target, Characteristic):
            return target.value_handle
        if isinstance(target, Descriptor):
            return target.handle
        if isinstance(target, int) and not 0x1800 <= target <= 0x2BFF:
            return target
        return self.characteristic(target).value_handle

    # -- opérations
    async def read(self, target) -> bytes:
        h = self._handle(target)
        data = (await self._request(struct.pack("<BH", 0x0A, h)))[1:]
        while len(data) and len(data) % (self.mtu - 1) == 0:      # valeur longue
            try:
                more = (await self._request(struct.pack("<BHH", 0x0C, h, len(data))))[1:]
            except ATTError:
                break
            if not more:
                break
            data += more
        return data

    async def write(self, target, data: bytes, response: bool = True):
        h = self._handle(target)
        if response:
            await self._request(struct.pack("<BH", 0x12, h) + bytes(data))
        else:
            self.sock.send(struct.pack("<BH", 0x52, h) + bytes(data))

    async def start_notify(self, target, callback):
        c = target if isinstance(target, Characteristic) else self.characteristic(target)
        if c.cccd is None:
            raise KeyError(f"{c.uuid} n'a pas de descripteur de notification")
        self._notify[c.value_handle] = lambda _h, data: callback(c, data)
        value = 2 if (c.properties & 0x20 and not c.properties & 0x10) else 1
        await self._request(struct.pack("<BHH", 0x12, c.cccd, value))

    async def stop_notify(self, target):
        c = target if isinstance(target, Characteristic) else self.characteristic(target)
        self._notify.pop(c.value_handle, None)
        if c.cccd is not None and self.sock:
            await self._request(struct.pack("<BHH", 0x12, c.cccd, 0))


# ------------------------------------------------------------- ligne de commande

def parse_hr(data: bytes) -> tuple[int, list[int]]:
    """Heart Rate Measurement (0x2A37) -> (bpm, intervalles RR en ms)."""
    flags = data[0]
    if flags & 0x01:
        bpm, off = int.from_bytes(data[1:3], "little"), 3
    else:
        bpm, off = data[1], 2
    if flags & 0x08:
        off += 2
    rr = []
    if flags & 0x10:
        rr = [int.from_bytes(data[i:i + 2], "little") * 1000 // 1024
              for i in range(off, len(data) - 1, 2)]
    return bpm, rr


async def _cli_scan(seconds: float):
    sc = Scanner()
    await sc.start()
    await asyncio.sleep(seconds)
    await sc.stop()
    for a in sorted(sc.found.values(), key=lambda a: -a.rssi):
        kind = "aléatoire" if a.random else "publique"
        print(f"{a.address}  {a.rssi:4d} dBm  {kind:9s}  {a.name or ''}")


async def _cli_dump(addr: str, random: bool):
    async with Client(addr, random) as c:
        print(f"Connecté à {addr}, MTU {c.mtu}")
        for s in c.services:
            print(f"service {s.uuid}  [{s.start:#06x}-{s.end:#06x}]")
            for ch in s.characteristics:
                print(f"  {ch.uuid}  handle {ch.value_handle:#06x}  {','.join(ch.property_names)}")


async def _cli_hr(addr: str, random: bool, seconds: float | None):
    def show(_c, data):
        bpm, rr = parse_hr(data)
        print(f"{bpm:3d} bpm" + ("  RR " + " ".join(f"{v} ms" for v in rr) if rr else ""),
              flush=True)

    async with Client(addr, random) as c:
        gone = asyncio.Event()
        c.on_disconnect = lambda _c: gone.set()
        await c.start_notify(0x2A37, show)
        try:
            await asyncio.wait_for(gone.wait(), seconds)
        except asyncio.TimeoutError:
            await c.stop_notify(0x2A37)


async def _helper_scan(node: str):
    """Côté root : scanne et écrit les annonces en JSON jusqu'à la fin de l'entrée standard."""
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()

    def on_stdin():
        if not os.read(0, 4096):
            loop.remove_reader(0)
            stop.set()

    def emit(adv):
        try:
            print(adv.to_json(), flush=True)
        except OSError:
            stop.set()

    sc = Scanner(node)
    await sc.start(emit)
    loop.add_reader(0, on_stdin)
    parent = os.getppid()
    try:
        while not stop.is_set() and os.getppid() == parent:
            try:
                await asyncio.wait_for(stop.wait(), 1.0)
            except asyncio.TimeoutError:
                pass
    finally:
        await sc.stop()


async def _helper_encrypt(address: str, node: str):
    ediv, rand, ltk = sys.stdin.readline().split()
    await encrypt_link(address, int(ediv), int(rand), bytes.fromhex(ltk), node)


def main(argv):
    if len(argv) >= 3 and argv[0] == "_helper":
        try:
            if argv[1] == "scan":
                asyncio.run(_helper_scan(argv[2]))
            elif argv[1] == "encrypt" and len(argv) >= 4:
                asyncio.run(_helper_encrypt(argv[2], argv[3]))
            else:
                return 2
        except Exception as e:                       # message court pour le processus appelant
            print(f"{type(e).__name__}: {e}", file=sys.stderr)
            return 1
        return 0
    random = "--random" in argv
    args = [a for a in argv if a != "--random"]
    if len(args) >= 1 and args[0] == "scan":
        asyncio.run(_cli_scan(float(args[1]) if len(args) > 1 else 8.0))
    elif len(args) >= 2 and args[0] == "dump":
        asyncio.run(_cli_dump(args[1], random))
    elif len(args) >= 2 and args[0] == "hr":
        asyncio.run(_cli_hr(args[1], random, float(args[2]) if len(args) > 2 else None))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        print("\nArrêt.")
