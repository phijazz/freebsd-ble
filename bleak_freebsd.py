"""Backend bleak pour FreeBSD, au-dessus de fbsdble (pile Bluetooth netgraph).

Deux façons de l'utiliser :

  1. explicitement :
        from bleak_freebsd import BleakScannerFreeBSD, BleakClientFreeBSD
        BleakScanner(backend=BleakScannerFreeBSD) / BleakClient(dev, backend=BleakClientFreeBSD)

  2. pour des programmes non modifiés : `python bleak_freebsd.py --enable` pose un
     fichier .pth dans l'environnement Python courant ; bleak choisit alors ce
     backend tout seul sous FreeBSD.

Les caractéristiques protégées demandent un lien chiffré : la clé d'appairage est
lue dans ~/.config/fbsdble/bonds.conf (bloc device{…} produit par lepair) et le
chiffrement est activé à la connexion quand une clé existe.
"""

import os
import sys
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fbsdble  # noqa: E402

from bleak.backends.characteristic import BleakGATTCharacteristic  # noqa: E402
from bleak.backends.client import BaseBleakClient  # noqa: E402
from bleak.backends.descriptor import BleakGATTDescriptor  # noqa: E402
from bleak.backends.device import BLEDevice  # noqa: E402
from bleak.backends.scanner import AdvertisementData, BaseBleakScanner  # noqa: E402
from bleak.backends.service import BleakGATTService, BleakGATTServiceCollection  # noqa: E402
from bleak.exc import BleakDeviceNotFoundError, BleakError, BleakGATTProtocolError  # noqa: E402

BACKEND_ID = "freebsd-netgraph"


def _wrap(exc: Exception) -> Exception:
    """Traduit les erreurs de fbsdble en erreurs bleak."""
    if isinstance(exc, fbsdble.ATTError):
        if exc.code in (0x05, 0x0F) and fbsdble.load_bond_any() is None:
            return BleakError(f"{exc} — le périphérique exige un lien chiffré : appairez-le (lepair) "
                              f"et enregistrez sa clé dans {fbsdble.BONDS}")
        return BleakGATTProtocolError(exc.code)
    if isinstance(exc, (OSError, KeyError, ConnectionError, TimeoutError)):
        return BleakError(str(exc))
    return exc


class BleakScannerFreeBSD(BaseBleakScanner):
    """Scan LE par socket HCI brut (assistant root lancé par doas si besoin)."""

    def __init__(self, detection_callback=None, service_uuids=None, scanning_mode="active",
                 **kwargs: Any):
        super().__init__(detection_callback, service_uuids)
        self._scanner = fbsdble.Scanner(kwargs.get("node", "ubt0hci"))

    def _on_adv(self, adv: fbsdble.Advertisement) -> None:
        if not self.is_allowed_uuid(adv.services):
            return
        data = AdvertisementData(
            local_name=adv.name,
            manufacturer_data=dict(adv.manufacturer),
            service_data=dict(adv.service_data),
            service_uuids=list(adv.services),
            tx_power=adv.tx_power,
            rssi=adv.rssi,
            platform_data=(adv,),
        )
        device = self.create_or_update_device(
            adv.address, adv.address.upper(), adv.name, {"random": adv.random}, data)
        self.call_detection_callbacks(device, data)

    async def start(self) -> None:
        self.seen_devices = {}
        try:
            await self._scanner.start(self._on_adv)
        except OSError as e:
            raise _wrap(e) from e

    async def stop(self) -> None:
        await self._scanner.stop()


class BleakClientFreeBSD(BaseBleakClient):
    """Client GATT sur socket L2CAP/ATT."""

    def __init__(self, address_or_ble_device, *, disconnected_callback=None, services=None,
                 timeout: float = 30, **kwargs: Any):
        super().__init__(address_or_ble_device, disconnected_callback=disconnected_callback,
                         timeout=timeout)
        self._random = bool(kwargs.get("random", False))
        self._name = None
        if isinstance(address_or_ble_device, BLEDevice):
            self._name = address_or_ble_device.name
            details = address_or_ble_device.details
            if isinstance(details, dict):
                self._random = bool(details.get("random", self._random))
        self._client: fbsdble.Client | None = None
        self._closing = False

    @property
    def name(self) -> str:
        return self._name or self.address

    @property
    def mtu_size(self) -> int:
        return self._client.mtu if self._client else 23

    @property
    def is_connected(self) -> bool:
        return bool(self._client and self._client.is_connected)

    def _on_lost(self, _client) -> None:
        if not self._closing and self._disconnected_callback:
            self._disconnected_callback()

    async def connect(self, pair: bool, **kwargs: Any) -> None:
        if self.is_connected:
            return
        timeout = kwargs.get("timeout", self._timeout)
        self._closing = False
        client = fbsdble.Client(self.address.lower(), self._random, timeout)
        try:
            await client.connect(encrypt=True if pair else None)
        except (TimeoutError, OSError) as e:
            if isinstance(e, TimeoutError) or getattr(e, "errno", None) in (60, 64, 65):
                raise BleakDeviceNotFoundError(self.address, f"{self.address} ne répond pas") from e
            raise _wrap(e) from e
        except (KeyError, fbsdble.ATTError) as e:
            raise _wrap(e) from e
        client.on_disconnect = self._on_lost
        self._client = client
        self._build_services()
        if self._name is None:
            try:
                self._name = (await client.read(0x2A00)).decode("utf-8", "replace")
            except Exception:
                pass

    def _build_services(self) -> None:
        coll = BleakGATTServiceCollection()
        for s in self._client.services:
            svc = BleakGATTService(s, s.start, s.uuid)
            coll.add_service(svc)
            for c in s.characteristics:
                ch = BleakGATTCharacteristic(c, c.value_handle, c.uuid, c.property_names,
                                             lambda: self.mtu_size - 3, svc)
                coll.add_characteristic(ch)
                for d in c.descriptors:
                    coll.add_descriptor(BleakGATTDescriptor(d, d.handle, d.uuid, ch))
        self.services = coll

    async def disconnect(self) -> None:
        self._closing = True
        if self._client:
            await self._client.disconnect()
        self.services = None

    async def pair(self, *args: Any, **kwargs: Any) -> None:
        if not self._client:
            raise BleakError("non connecté")
        if self._client.encrypted:
            return
        try:
            await self._client.encrypt()
        except (KeyError, OSError) as e:
            raise BleakError(f"{e} — l'appairage lui-même se fait avec lepair, "
                             f"dont la sortie va dans {fbsdble.BONDS}") from e

    async def unpair(self) -> None:
        raise NotImplementedError("retirer le bloc du périphérique de " + fbsdble.BONDS)

    async def read_gatt_char(self, characteristic, *, use_cached: bool = False, **kwargs: Any):
        try:
            return bytearray(await self._client.read(characteristic.obj))
        except (fbsdble.ATTError, OSError) as e:
            raise _wrap(e) from e

    async def read_gatt_descriptor(self, descriptor, *, use_cached: bool = False, **kwargs: Any):
        try:
            return bytearray(await self._client.read(descriptor.obj))
        except (fbsdble.ATTError, OSError) as e:
            raise _wrap(e) from e

    async def write_gatt_char(self, characteristic, data, response: bool) -> None:
        try:
            await self._client.write(characteristic.obj, bytes(data), response)
        except (fbsdble.ATTError, OSError) as e:
            raise _wrap(e) from e

    async def write_gatt_descriptor(self, descriptor, data) -> None:
        try:
            await self._client.write(descriptor.obj, bytes(data), True)
        except (fbsdble.ATTError, OSError) as e:
            raise _wrap(e) from e

    async def start_notify(self, characteristic, callback, **kwargs: Any) -> None:
        try:
            await self._client.start_notify(characteristic.obj,
                                            lambda _c, data: callback(bytearray(data)))
        except (fbsdble.ATTError, OSError, KeyError) as e:
            raise _wrap(e) from e

    async def stop_notify(self, characteristic) -> None:
        try:
            await self._client.stop_notify(characteristic.obj)
        except (fbsdble.ATTError, OSError) as e:
            raise _wrap(e) from e


def install() -> None:
    """Fait de ce backend le choix par défaut de bleak (sous FreeBSD uniquement)."""
    if not sys.platform.startswith("freebsd"):
        return
    import bleak
    import bleak.backends.client as bc
    import bleak.backends.scanner as bs

    def scanner_type():
        return (BleakScannerFreeBSD, BACKEND_ID)

    def client_type():
        return (BleakClientFreeBSD, BACKEND_ID)

    bs.get_platform_scanner_backend_type = scanner_type
    bc.get_platform_client_backend_type = client_type
    bleak.get_platform_scanner_backend_type = scanner_type
    bleak.get_platform_client_backend_type = client_type


def _enable() -> str:
    """Pose le .pth qui active le backend dans l'environnement Python courant."""
    import sysconfig
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(sysconfig.get_paths()["purelib"], "bleak_freebsd.pth")
    with open(path, "w") as f:
        f.write(f"{here}\n")
        f.write("import sys; sys.platform.startswith('freebsd') and "
                "__import__('bleak_freebsd').install()\n")
    return path


if __name__ == "__main__":
    if sys.argv[1:] == ["--enable"]:
        print("backend activé :", _enable())
    else:
        print(__doc__)
