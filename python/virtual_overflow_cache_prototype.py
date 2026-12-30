"""
VirtualOverflowCache – rajallinen ylivuotopuskuri välimuistin eteen
=====================================================================

Ongelma jota tämä ratkaisee
----------------------------
Kun CPU:n suodatus-/kirjoitusnopeus ylittää päävälimuistin
tyhjentymisnopeuden, syntyy pullonkaula: dataa tulee nopeammin kuin
vanhaa ehditään käsitellä/poistaa, ja päävälimuisti täyttyy.

Tämä moduuli tarjoaa "liimattavan" väliportaan päävälimuistin eteen:

  1. RAJALLINEN ylivuotopuskuri (max_overflow) johon mahtumaton data
     laitetaan väliaikaisesti odottamaan. Kova katto -> EI KOSKAAN
     rajattomasti kasvava, ei muistivuotoa.
  2. Taustalla pyörivä "kierrättäjä" (recycler), joka työntää
     ylivuotodataa FIFO-järjestyksessä takaisin päävälimuistiin heti
     kun sinne vapautuu tilaa.
  3. Progressiivinen backpressure: kun puskuri lähestyy kattoa,
     put()-kutsuja hidastetaan ohjelmallisesti, jotta järjestelmä
     ehtii tasapainottua eikä data häviä hallitsemattomasti.
  4. Thread-safe (lukot) rinnakkaista käyttöä varten, ja on_drop-
     callback varmistaa ettei data koskaan katoa hiljaa - jos jotain
     joudutaan hylkäämään täydeltä katolta, se aina raportoidaan.

Käyttö: annat tälle funktiot, joilla se puhuu OMAN päävälimuistisi
kanssa (put_fn, valinnainen get_room_fn) - loput hoituu automaattisesti.
"""

import threading
import time
import collections
import logging
from typing import Any, Callable, Optional, Hashable

logger = logging.getLogger("virtual_overflow_cache")


class VirtualOverflowCache:
    """
    Rajallinen ylivuotovälimuisti + backpressure-kierrätin.

    Parametrit
    ----------
    put_fn : Callable[[key, value], bool]
        Yrittää kirjoittaa päävälimuistiin. True = mahtui, False = täynnä.
    max_overflow : int
        Ylivuotopuskurin KOVA YLÄRAJA. Ei koskaan ylitetä -> ei vuotoa.
    get_room_fn : Callable[[], int] | None
        Valinnainen: kertoo kuinka monta paikkaa on juuri nyt vapaana
        päävälimuistissa (nopeuttaa kierrätystä).
    high_watermark : float (0..1]
        Täyttöaste jonka jälkeen aletaan hidastaa uusia kirjoituksia.
    recycle_interval : float
        Kierrättäjän lepoaika (s) kun mitään ei ollut siirrettävää.
    max_throttle_delay : float
        Suurin viive (s) jonka put() voi lisätä kun puskuri on lähes täynnä.
    on_drop : Callable[[key, value], None] | None
        Kutsutaan kun data hylätään (molemmat tasot täynnä) - datan
        katoaminen näkyy aina, ei koskaan hiljaisesti.
    """

    def __init__(
        self,
        put_fn: Callable[[Hashable, Any], bool],
        max_overflow: int,
        get_room_fn: Optional[Callable[[], int]] = None,
        high_watermark: float = 0.8,
        recycle_interval: float = 0.05,
        max_throttle_delay: float = 0.25,
        on_drop: Optional[Callable[[Hashable, Any], None]] = None,
    ):
        if max_overflow <= 0:
            raise ValueError("max_overflow pitää olla > 0 (rajallinen katto on pakollinen)")
        if not (0 < high_watermark <= 1):
            raise ValueError("high_watermark pitää olla välillä (0, 1]")

        self._put_fn = put_fn
        self._get_room_fn = get_room_fn
        self._max_overflow = max_overflow
        self._high_watermark = high_watermark
        self._recycle_interval = recycle_interval
        self._max_throttle_delay = max_throttle_delay
        self._on_drop = on_drop

        self._overflow: collections.deque = collections.deque()  # FIFO -> reilu kierrätys
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._recycler_thread: Optional[threading.Thread] = None

        self.stats = {
            "written_direct": 0,
            "written_overflow": 0,
            "recycled": 0,
            "dropped": 0,
            "throttle_events": 0,
        }

    # ------------------------------------------------------------------
    # Julkinen rajapinta
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Käynnistää taustalla pyörivän kierrätyssäikeen."""
        if self._recycler_thread and self._recycler_thread.is_alive():
            return
        self._stop_event.clear()
        self._recycler_thread = threading.Thread(
            target=self._recycle_loop, daemon=True, name="overflow-recycler"
        )
        self._recycler_thread.start()
        logger.info("VirtualOverflowCache: kierrätyssäie käynnistetty")

    def stop(self) -> None:
        """Pysäyttää kierrätyssäikeen siististi."""
        self._stop_event.set()
        if self._recycler_thread:
            self._recycler_thread.join(timeout=2.0)
        logger.info("VirtualOverflowCache: kierrätyssäie pysäytetty")

    def put(self, key: Hashable, value: Any) -> bool:
        """
        Kirjoittaa datan. Yrittää ensin suoraan päävälimuistiin; jos ei
        mahdu, siirtää sen ylivuotopuskuriin (jos tilaa) ja soveltaa
        tarvittaessa backpressure-viivettä.

        Palauttaa True jos data otettiin vastaan, False jos jouduttiin
        hylkäämään (molemmat tasot täynnä - ks. on_drop).
        """
        if self._put_fn(key, value):
            with self._lock:
                self.stats["written_direct"] += 1
            return True

        with self._lock:
            current_len = len(self._overflow)
            fill_ratio = current_len / self._max_overflow

            if current_len >= self._max_overflow:
                # KOVA KATTO - data hylätään, puskuria ei koskaan
                # kasvateta tämän yli. Tämä estää muistivuodon.
                self.stats["dropped"] += 1
                drop_cb = self._on_drop
            else:
                self._overflow.append((key, value))
                self.stats["written_overflow"] += 1
                drop_cb = None

        if drop_cb is not None:
            drop_cb(key, value)
            return False

        if fill_ratio >= self._high_watermark:
            self._apply_throttle(fill_ratio)

        return True

    def overflow_len(self) -> int:
        with self._lock:
            return len(self._overflow)

    def overflow_fill_ratio(self) -> float:
        with self._lock:
            return len(self._overflow) / self._max_overflow

    # ------------------------------------------------------------------
    # Sisäinen logiikka
    # ------------------------------------------------------------------

    def _apply_throttle(self, fill_ratio: float) -> None:
        """
        Hidastaa kutsujaa progressiivisesti sitä enemmän mitä täydempi
        puskuri on. Tämä on pyydetty "väliaikainen suodatuksen hidastus":
        antaa kierrättäjälle aikaa tyhjentää puskuria ennen kattoa.
        """
        span = max(1e-9, 1.0 - self._high_watermark)
        overshoot = min(1.0, (fill_ratio - self._high_watermark) / span)
        delay = overshoot * self._max_throttle_delay

        with self._lock:
            self.stats["throttle_events"] += 1

        if delay > 0:
            time.sleep(delay)

    def _recycle_loop(self) -> None:
        """
        Yrittää jatkuvasti työntää vanhinta ylivuotodataa takaisin
        päävälimuistiin sitä mukaa kun tilaa vapautuu. FIFO-järjestys
        varmistaa ettei mikään alkio jää loputtomiin jonoon.
        """
        while not self._stop_event.is_set():
            moved_any = False
            room_hint = self._get_room_fn() if self._get_room_fn else None
            attempts = room_hint if room_hint is not None else 32

            for _ in range(max(0, attempts)):
                with self._lock:
                    if not self._overflow:
                        break
                    key, value = self._overflow[0]  # katso vanhin, älä vielä poista

                if self._put_fn(key, value):
                    with self._lock:
                        if self._overflow and self._overflow[0] == (key, value):
                            self._overflow.popleft()
                            self.stats["recycled"] += 1
                    moved_any = True
                else:
                    break  # päävälimuisti yhä täynnä -> lopeta tämä kierros

            wait = self._recycle_interval if not moved_any else 0.0
            self._stop_event.wait(wait)


# ----------------------------------------------------------------------
# Esimerkkikäyttö
# ----------------------------------------------------------------------
if __name__ == "__main__":
    import random

    logging.basicConfig(level=logging.INFO)

    # Yksinkertainen "päävälimuisti" esimerkkinä (esim. kokoa 50)
    main_cache: dict = {}
    MAIN_CACHE_MAX = 50
    cache_lock = threading.Lock()

    def put_fn(key, value) -> bool:
        with cache_lock:
            if key in main_cache or len(main_cache) < MAIN_CACHE_MAX:
                main_cache[key] = value
                return True
            return False

    def get_room_fn() -> int:
        with cache_lock:
            return max(0, MAIN_CACHE_MAX - len(main_cache))

    def on_drop(key, value):
        logger.warning(f"HYLÄTTY (kaikki tasot täynnä): {key}")

    vcache = VirtualOverflowCache(
        put_fn=put_fn,
        max_overflow=200,       # kova katto ylivuodolle
        get_room_fn=get_room_fn,
        high_watermark=0.75,
        max_throttle_delay=0.05,
        on_drop=on_drop,
    )
    # Kuluttaja-säie: simuloi että päävälimuistin data käsitellään/
    # poistetaan ajan myötä (muuten "vapaata tilaa" ei koskaan synny,
    # eikä kierrätys pääsisi koskaan siirtämään mitään takaisin).
    consumer_stop = threading.Event()

    def consumer_loop():
        while not consumer_stop.is_set():
            with cache_lock:
                if main_cache:
                    oldest_key = next(iter(main_cache))
                    del main_cache[oldest_key]
            time.sleep(0.01)

    consumer_thread = threading.Thread(target=consumer_loop, daemon=True)
    consumer_thread.start()

    vcache.start()

    try:
        # Simuloidaan CPU:n kirjoittavan dataa nopeammin kuin cache tyhjenee
        for i in range(500):
            vcache.put(f"key-{i}", random.random())
            if i % 100 == 0:
                print(
                    f"i={i} overflow={vcache.overflow_len()} "
                    f"stats={vcache.stats}"
                )
        time.sleep(1.0)  # anna kierrättäjän ehtiä tyhjentää loput
        print("Lopputilanne:", vcache.stats, "overflow jäljellä:", vcache.overflow_len())
    finally:
        vcache.stop()
        consumer_stop.set()
