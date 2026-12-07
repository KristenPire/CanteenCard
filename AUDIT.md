# Audit of CanteenCard

## Group

| Name | GitHub login |
|---|---|
|  |  |
|  |  |
|  |  |

## Findings

One row per flaw. Every row needs an attack that **you ran yourself** on your own laptop.

| # | Flaw | Where (file and function, or URL) | How to attack (exact steps or command) | What the attacker gets | Severity | Fixed? (commit) |
|---|---|---|---|---|---|---|
| example | Name of the flaw | `web/app.py`, function `...` | The command or the steps, so that someone else can repeat it | What you could read, change or run | Critical / High / Medium / Low | `abc1234` or "no" |
| B1 | Top-up has no role check: any student can add money | `web/app.py`, `topup()` (line 296). It calls `login_required()` with no role, so any logged-in user passes. | Log in as `alice`/`alicepw`. In the browser console run: `fetch('/topup',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'username=alice&amount=500'})`. Reload the wallet. | A student mints money for any card. alice's balance went 20.00 -> 520.00. | Critical | `84ec90b` |
| B2 | Transfer does not check the amount sign or the balance | `web/app.py`, `transfer()` (line 209). No check that amount > 0, and no balance check. | Log in as `alice`. On the wallet page send a transfer to `bob` with amount `-100`. The code does `alice - (-100)` and `bob + (-100)`. | Steal money from any student. alice went up by 100, bob went to -87.50. | Critical | `a8db6a3` |
| B3 | Receipt API has no ownership check (IDOR) | `web/app.py`, `api_receipt()` (line 248). It selects by id only, never checks from_id/to_id is the caller. | Log in as `alice`. Open `http://localhost:8081/api/receipt/8` (or any id). | Read anyone's receipts: amount, sender, receiver and private message. | Medium | `96d3561` |
| B4 | Hardcoded default JWT secret, and API tokens never expire | `web/app.py`, `JWT_SECRET` (line 27) used by `_sign()` / `verify_jwt()`; `docker-compose.yml` did not set `JWT_SECRET`, so the public default `supersecret` was used, and `make_jwt()` added no `exp`. `/api/topup` trusts the token's `role` claim. | 1. Forge a token with payload `{"user_id":2,"username":"cashier.wu","role":"cashier"}` and sign it with HMAC-SHA256 using the public default secret `supersecret` (Python stdlib only). 2. `POST /api/topup` with `Authorization: Bearer <forged>` and JSON `{"username":"alice","amount":500}`. | Anyone who read the source can act as a cashier via the API and mint money on any card, no password; tokens also never expire. alice's balance went 20.00 -> 520.00. | Critical | `1c7786b` |

### B4 fix notes

- `JWT_SECRET` has no default any more. `app.py` refuses to start if it is missing or shorter than 32 chars, and `docker-compose.yml` reads it from `.env` with `${JWT_SECRET:?...}`. `.env` is in `.gitignore`; `.env.example` shows the format.
- Every token now carries `iat` and `exp` (1 hour). `verify_jwt()` rejects a token with no `exp` or an expired one, and still accepts only `alg: HS256`.
- Production: keep the secret in a secret manager, rotate it regularly and after any leak, and re-check the role in the database on each API call.

## The most severe flaw

Three sentences: which flaw, why it is the worst one, and how you fixed it.
