# DualSwitch-kohdeprofiilit

`target_profile.schema.json` määrittelee ne tiedot, jotka on lukittava ennen
uutta laitekohtaista optimointikierrosta. `template.json` ei ole hyväksytty
kohde; se on täytettävä oikeilla arvoilla ja sen `status` muutettava arvoon
`approved_target`.

`development_x86_64.json` on vain automaattisten testien kehitysprofiili. Sen
väylä- ja kapasiteettilukuja ei saa käyttää tuotteen suorituskykyväitteenä.

Tarkistus:

```sh
python3 tools/validate_target_profile.py target_profiles/template.json
python3 tools/validate_target_profile.py --require-approved oma_kohde.json
```
