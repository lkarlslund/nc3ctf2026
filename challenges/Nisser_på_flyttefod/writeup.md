# Nisser på flyttefod

- **ID:** 48
- **Category:** Kom godt i gang (static 35 points) (tag osint)
- **Type:** OSINT (Danish public registers)
- **Instance:** Flight Ops, `GET /api/flight_ops/<template>` for challenge 48
- **Flag:** `NC3{juleposten_fandt_endelig_hjem}`

## The questions

The instance serves a "Flyttejournal" form at `POST /indsend` with four fields,
each stamped `✓ Korrekt` or `✕ Prøv igen` independently:

| Field | Question | Answer |
| --- | --- | --- |
| `address` | the new full address | `Jegstrupvej 3, 8361 Hasselager` |
| `parcel` | the matrikel number, without ejerlav | `4bu` |
| `previous_user` | who used the building before the conversion | `Danfoss` |
| `energy_label` | the label in the 2026 report (lease required at least B) | `A2010` |

## Approach

**Which company moved.** NSK Vest (a sanitation contractor) moved in 2026 from
its three old locations, Aarhus, Silkeborg and Randers, into one building south
of Aarhus. Din Avis ran the story, "NSK Vest flytter ind i tidligere
Danfoss-bygning i Hasselager", which supplies both the address and the previous
tenant, and mentions the lease requiring an energy label of at least B.

**The matrikel number.** The address resolves through the parcel register. The
answer field wants only the number, so the ejerlav name is stripped:

```
~/.agents/skills/danish-public-data/scripts/opslag datafordeler parcel \
    Jegstrupvej 3 8361
# resolved to matrikel 4bu, ejerlav 1030454, "Hasselager By, Kolt"
# registreret_areal_m2 16153, bfe_nummer 4236716
```

**The energy label.** BFE number 4236716 identifies the property in the energy
register, and the label there is written with its scale year, not as a bare
letter: Energistyrelsen issued **A2010**, valid 24 April 2026 to 24 April 2036,
with a computed annual energy cost of 337.800 kr. and district heating.

## Gotchas

- `A` alone is rejected. The register writes the scale with its year, so submit
  `A2010`. `A2015`, `B` and `A-B` were all tried and failed.
- The older 2016 label for the same building was D, so a stale listing will
  mislead you; the 2026 report is the one the form expects.
- Matrikel numbers in this ejerlav carry letter suffixes (`4bu`). Keep them and
  drop the ejerlav name, as the form asks.

## Submitting

```
./bin/ctf instance 48 create      # instances expire after about an hour
curl -sk -X POST https://<instance>/indsend \
  --data-urlencode 'address=Jegstrupvej 3, 8361 Hasselager' \
  --data-urlencode 'parcel=4bu' \
  --data-urlencode 'previous_user=Danfoss' \
  --data-urlencode 'energy_label=A2010'
# <code id="flag">NC3{juleposten_fandt_endelig_hjem}</code>

./bin/ctf submit 48 'NC3{juleposten_fandt_endelig_hjem}'   # Correct
```
