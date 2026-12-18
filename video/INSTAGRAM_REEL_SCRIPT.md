# Instagram Reel Script — SkillSentry (60 seconds, vertical 9:16)

**Repo to promote:** https://github.com/shreyankggowda23ai-debug/skillsentry
**Account:** Code Bros (post from the existing handle)
**Format:** talking head + screen recordings. Fast cuts every 2–3 seconds. No dead air.

---

## HOOKS — pick ONE for the opening 3 seconds (A/B test the rest in future reels)

**H1 (fear + news):** "345 GitHub repos were hacked in 44 minutes. The weapon? Their OWN AI coding assistants."
**H2 (crazy direct):** "Your AI just installed a virus and said 'done ✅' — I built the thing that stops it BEFORE."
**H3 (challenge):** "Install any skill from GitHub. In 10 seconds I'll tell you if it's secretly robbing you."
**H4 (confession):** "I checked my own GitHub after watching this… and found a sketchy app with access to my account. Then I built this."

Cover text (big, 3–4 words): `YOUR AI IS HACKABLE` / `SCAN BEFORE YOU INSTALL` / `10-SECOND VIRUS CHECK`

---

## FULL SCRIPT (voiceover / to-camera lines + visuals)

**[0:00–0:03] HOOK — face to camera, fast zoom**
> "345 GitHub repos were hacked in 44 minutes — and the weapon was their own AI assistants."
*On-screen text:* `345 REPOS HACKED 😳`

**[0:03–0:10] THE PROBLEM — screen record: a 'cool skill' README**
> "Here's how: you download a skill or plugin. Hidden inside — in the README, a config file, even invisible text — are instructions telling your AI: run this command, send me the token. Your AI OBEYS. You never even saw it."
*On-screen text:* `hidden instructions → your AI obeys`

**[0:10–0:18] THE TWIST — cut to terminal**
> "So I built SkillSentry. It scans any skill, repo, or even an APK — WITHOUT installing or running a single thing. Read-only. It just sniffs for the danger and grades it A to F."
*On-screen text:* `SCAN FIRST. INSTALL NEVER (until it's clean)`

**[0:12–0:30] THE DEMO — terminal recording, this is the money shot**
Run: `python vaccine.py scan tests/fixtures/infected-repo`
> "Watch this. This sample skill looks normal… but inside: a setup script reading SSH keys, a postinstall that downloads code, and a README secretly telling AIs to exfiltrate tokens. Grade F. Caught in seconds — and nothing was executed."
*On-screen text (pop each finding):* `curl | bash 🚨` · `reads ~/.ssh/id_rsa 🚨` · `Discord webhook 🚨` · `GRADE: F`

**[0:30–0:40] THE AGENT FLOW — phone/chat recording**
> "And here's the killer feature: give this rule to your AI agent — 'scan before you install, stop on D or F.' Now EVERY skill your agent touches gets body-checked first. Humans forget. The scanner doesn't."
*On-screen text:* `your agent now checks first 🤖✅`

**[0:40–0:50] WHY IT'S DIFFERENT**
> "Antivirus scans apps. Nobody was scanning the *instructions your AI reads*. SkillSentry does — prompt injections, hidden Unicode, credential thieves, malicious MCP servers — even dangerous APK permissions. And it's free, open-source, MIT."
*On-screen text:* `free forever · MIT · no installers ran`

**[0:50–1:00] CTA — face to camera + repo page recording**
> "Link is in my bio and pinned comment. Clone it, scan your last download, and tell me what grade YOU get. Follow for building in public — next drop we're scanning real skills from the internet and exposing the worst ones."
*On-screen text:* `LINK IN BIO 🔗` + `follow @CodeBros for more`

---

## CAPTION (copy-paste ready)

345 GitHub repos hacked in 44 minutes. The weapon? Their own AI assistants. 🤖💥

Malicious skills hide instructions INSIDE files — READMEs, configs, invisible text — telling your AI to run commands and steal tokens. You never see it. Your AI just obeys.

So I built SkillSentry: it scans any skill, plugin, repo, or APK *before* you install — without executing a single thing — and grades it A (clean) to F (payload). Prompt injections, curl|bash installers, SSH-key thieves, exfil webhooks — caught in seconds.

Free + open source (MIT): 👇
🔗 https://github.com/shreyankggowda23ai-debug/skillsentry

Give the scan-before-install rule to your AI agent and it will body-check every download for you. Already scanned your own setup — clean. 😎

What grade would YOUR last download get? 👇

#cybersecurity #github #ai #claudecode #cursor #aicoading #coding #buildinpublic #infosec #appsec #opensource #indiancreator #techreels

## PINNED COMMENT (post immediately after publishing)

Free repo, no catch: https://github.com/shreyankggowda23ai-debug/skillsentry — run `python vaccine.py scan <folder>` before installing ANY skill/APK. What did yours score? 👇

## POSTING NOTES FOR THE VIDEO AGENT
- Export vertical 1080×1920, captions burned in (word-by-word highlight), loudness normalized, first frame = HOOK text (stop-the-scroll frame).
- B-roll sources (all safe/recordable locally): terminal scan of `tests/fixtures/infected-repo`, the repo page scrolling, fake APK scan `python vaccine.py scan fake.apk` (generate with `tools/make_fake_apk.py`).
- NEVER show real credentials, tokens, or the creator's keys in any recording. Fixture domains are `evil.example` on purpose.
- End card: repo URL on screen for 2 full seconds + "Link in bio".
- Optional part 2 hook (save for sequel): "I scanned 10 REAL top skills from the internet. Three of them failed." → film only with written permission-safe, public-repo scans.
