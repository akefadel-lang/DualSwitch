# DualSwitch v6 · Round 66

Versio 6.0.0 on julkaistu [GNU GPLv3 -lisenssillä](../LICENSE) (vain versio 3). [Projektin tarina](About_this_project.md) on englanniksi tekijän omilla sanoilla.

## Ensimmäinen koe

Tarvitset Linuxin x86-64-ympäristön, GCC:n, GNU Maken, OpenSSL 3:n kehityspaketin ja Python 3:n. Käytä erillistä testikopiota. Aja projektin juuresta ensin viiden sekunnin testi.

```bash
sh kaynnista.sh pika
```

Käynnistin kääntää sillan tilapäiskansioon ja ajaa kaksi työparia osoitteessa `127.0.0.1`. Tarkista, että lähetetty ja hyväksytty määrä täsmäävät, sokettipudotuksia ei ole ja lopussa näkyy `PASS`. Kansion `tulokset/` lokit voivat sisältää koneen omia tiedostopolkuja.

## Pidemmät ajot

Valitse yksi komento kerrallaan. Ensimmäinen luku on kaikkien työparien yhteisnopeus paketteina sekunnissa ja toinen työparien lukumäärä. Näillä asetuksilla tehtiin [tallennetut paikallisajot](measurements.md).

```bash
sh udp_1min.sh 300000 2
sh udp_5min.sh 240000 4
sh udp_10min.sh 360000 6
```

Ilman lisäargumentteja kaikki kolme käyttävät kahta paria ja yhteensä 240 000 pakettia/s. Yksi työpari hoitaa yhden istunnon. Kiinteä tahdistus käyttää ennalta määritettyjä rajoja.

Muistissa tehtävä kestävyyskoe ja sen jälkeiset suorituskykymittaukset käynnistyvät erillisestä puhtaasta kopiosta seuraavasti.

```bash
cd c
sh run_round66_performance.sh --run-10min-and-benchmarks
```

[Englanninkielinen testiohje](../BUILD_AND_TEST.md) sisältää ympäristövaatimukset ja kielten väliset tarkistukset. [Laitetiedoissa](hardware.md) erotellaan CPU-Z:n hetkellinen lukema ja omistajan arvio enimmäisjännitteestä. Ohjelma toimii käyttäjätilassa ilman omaa ydinmoduulia. UDP-silta käyttää Linuxin verkkopinoa ja ajoitusta.
