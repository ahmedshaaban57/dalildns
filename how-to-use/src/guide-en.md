# {{NAME}}: the complete guide

This guide starts from zero. You do not need to know anything about DNS. It takes you from the downloaded file to a report that you can send to somebody, and explains every button and every result.

[[contents]]

## What it does

When you type a name such as `wikipedia.org`, your computer first asks a **DNS server** for the address of that website. DNS is the phone book of the internet: name in, address out. If the phone book is wrong, slow or silent, the website does not open, even though the internet works.

{{NAME}} asks several DNS servers the same questions, compares the answers and tells you in plain words:

- everything is fine, or
- something is different, whether that is normal, and what to do about it.

Use it when a website opens for somebody else but not for you, when a work website stops opening on the VPN, when websites take long to start, or when you want to know whether something changes your answers.

> The program is called {{NAME}}. Its file and its command are called `{{CMD}}`. They are the same thing.

### What it does not do

- It does not repair anything. It tells you where the problem is.
- It changes no setting in Windows or in your router, and needs no administrator rights.
- It does not measure your internet speed, only how fast DNS answers.
- "Your DNS is fine" is about the websites and servers that you checked, at that moment.

## Install and open it on Windows

There is nothing to install. The program is one folder.

1. Open the [Releases page](https://github.com/ahmedshaaban57/dalildns/releases) in your browser. Under **Assets** of the newest version, click `dnsrel-windows.zip`. It is about 10 MB.
2. Open **File Explorer** (the yellow folder icon in the bar at the bottom) and click **Downloads** on the left.
3. Right-click `dnsrel-windows.zip`, choose **Extract All...**, then click **Extract**. A new window opens.
4. Open the folder `dnsrel-windows` in it.
5. Double-click `START_DNSREL.bat`. Windows may show the name without `.bat`.
6. A black window opens. **Leave it open: it is the program.** Your browser then opens the page by itself.

If the browser does not open, type the address that the black window shows into your browser. It is usually `http://127.0.0.1:9553/`.

> **"Windows protected your PC"** can appear the first time, because the file has no paid signature. If you got the file from the Releases page above, click **More info**, then **Run anyway**.

> **If Windows asks about the network:** allowing **Private networks** is enough.

### An icon on the desktop

1. Right-click `START_DNSREL.bat`.
2. On Windows 11, click **Show more options** first.
3. Choose **Send to**, then **Desktop (create shortcut)**.

Do not move the folder afterwards, or make the icon again.

### Close it, remove it, update it

- **Close:** close the black window.
- **Remove:** delete the folder.
- **Update:** download the new zip, extract it, and delete the old folder.

## Open it on Linux or a Mac

You need [Go](https://go.dev/dl/) 1.26 or newer and Git. Then run in a terminal:

```
git clone https://github.com/ahmedshaaban57/dalildns
cd dalildns
go run ./cmd/dnsrel gui
```

The first start downloads four small libraries and takes about 10 to 30 seconds. To stop it, press Ctrl+C in the terminal. It has been tested on Linux. For a Mac, we only checked that it builds.

## Try the practice check first

The practice check uses three made-up servers inside the program, with three problems planted on purpose. It does not touch your network, so it is the best way to learn what a problem looks like.

1. On the first page, click **Try a practice check** at the bottom right.
2. Wait a few seconds.

![The result of the practice check: three planted problems](../images/en-4-problems.png)

The blue bar at the top reminds you that this is practice. Each problem has a short sentence, **What it means** and **What to do**.

## Check your own network

![The first page](../images/en-1-setup.png)

1. If you still see an old result, click **Change websites or servers**.
2. Under **Which websites?**, keep the ready list, or type a website and click **Add**. If one website gives you trouble, add that one.
3. Under **Which DNS servers?**, keep what is already ticked. Good for a start: **This computer's DNS**, **Your router** and **Cloudflare**.
4. Leave **How careful?** on **Normal**.
5. Click **Check my DNS**.

Answers appear while they arrive. **Stop** ends the check early.

![A check while it runs](../images/en-2-running.png)

### Every control on the first page

| Control | What it does |
|---|---|
| عربي / English | Changes the language |
| The moon | Changes between light and dark |
| Add (websites) | Adds what you typed. You can paste several names, or a whole address such as `https://example.com/page` |
| The x next to a website | Removes that website |
| Use popular sites | Puts the ready list back |
| Remove all | Empties the list |
| The boxes under "Which DNS servers?" | Choose 2 to 6 servers |
| Add (servers) | Adds a server by its address, see below |
| How careful? | How often it asks, see below |
| Check my DNS | Starts the check |
| Try a practice check | Starts the check with made-up servers |

### Which servers?

| Server | What it is |
|---|---|
| This computer's DNS | What your programs use now |
| Your router | The box that gives you internet |
| Cloudflare, Google | Public servers, good to compare with |
| Cloudflare, encrypted | The same public server over a secure connection, so nobody can change its answers on the way |

To add another one, type its address:

| You type | It means |
|---|---|
| `9.9.9.9` | An ordinary DNS server |
| `192.168.1.1:5353` | The same, on an unusual port |
| `https://1.1.1.1/dns-query` | Encrypted: DNS over HTTPS |
| `tls://9.9.9.9` | Encrypted: DNS over TLS |

> The servers you pick see the names you ask about. Do not ask a public server about a secret name of your company.

### How careful?

| Choice | What it does | When |
|---|---|---|
| Quick | One round | A quick look |
| Normal | Two rounds | Most of the time |
| Careful | Four rounds | The problem comes and goes |

With a healthy network, Normal takes about 5 seconds. If a server does not answer it can take half a minute, because the program waits and asks again before it judges.

## Read the result

### The big colour

![A healthy network](../images/en-3-fine.png)

| Colour | Meaning |
|---|---|
| Green: All good | Nothing needs fixing for the websites you checked |
| Yellow: Worth a look | Something is unusual or could not be confirmed |
| Red: Problem | Something can stop you or send you to a wrong place |

Under it: **Check again** repeats the same check, and **Change websites or servers** goes back.

### Tab "Summary"

Start here. Problems come first, the most serious one on top. **Good to know** holds notes: nothing to fix. Below them is one card per server:

![One card per server](../images/en-5-servers.png)

- **Typical answer time:** under 100 ms you will not notice it.
- **Questions answered:** if it says 8 of 10, two questions got no usable answer.
- **Says "not found" correctly:** what the server does with a name that does not exist.

### Tab "Every answer"

![Every website against every server](../images/en-6-answers.png)

| Cell | Meaning |
|---|---|
| Answered | The server gave this address |
| Answer in dispute | It answered, but the name is part of a problem in the summary |
| Does not exist | The server says there is no such name |
| No address | The name exists, but has no IPv4 address |
| No answer | The server never replied. That is **not** the same as "does not exist" |
| Server error | The server replied that it could not find out |
| Refused | The server does not want to answer you |
| Failed | The question could not be completed |

Click a cell for its details: the addresses, the time, how long the answer may be remembered, how many attempts it took and, when the server says so, **the server's own reason** (for example "Blocked").

![The details of one answer](../images/en-7-details.png)

### Tab "Expert details"

The same findings with their technical names, evidence and next steps. This is what network staff want to see.

![A finding with its evidence](../images/en-8-expert.png)

### Tab "What the words mean"

A dictionary of every label that the program can use.

### Send the report to somebody

1. Open **Every answer** or **Expert details**.
2. Scroll to **Download the full report**.
3. Click **HTML**: it opens in any browser. **Markdown** is for tickets, **JSON** is for programs.
4. The file is in your Downloads folder.

The report contains the names you checked and the addresses of your DNS servers. Read it before you send it outside.

## What each result means

In the table, "Server" stands for a server's name and `example.com` for the website.

### Serious

| You see | Meaning | What to do |
|---|---|---|
| Server sends you to an address that is not the real `example.com` | The address showed another website's security certificate | Type no password there. Use another DNS server. If it is a filter you know, it is on purpose |
| DNS answers are being changed on the way to you | Every ordinary server disagrees with the encrypted one, which proved to be right | Turn on "Secure DNS" in your browser, unless your work does it |
| No DNS server answered: you may be offline | Nothing answered | Check the cable, the Wi-Fi and the router |
| Ordinary DNS does not work here, only encrypted DNS does | A firewall blocks ordinary DNS | Ask who runs the network |
| Every server says "not found" for `example.com`, which is wrong | Something answers in place of the real servers | Sign in to the Wi-Fi first (hotel, café), or ask who runs the network |
| Server gives a different address for `example.com` than the other servers | One server is the odd one out | Check again. If it stays, use one of the others |
| Server sends you to an address for names that don't exist | It turns typing mistakes into an ads page | Turn off "DNS assist" in the router, or use another server |
| Server refuses to answer ... security check (DNSSEC) fails | The website's signatures do not check out | Usually the website must fix it. Try another server |
| Server sends its answer in an order some programs cannot read | Some Linux programs will not find the address | Use another server, or update the router |
| The hosts file on this computer sends you to an address that is not the real `example.com` | A list on your own computer overrides DNS | Scan for viruses, then delete the line |

### Medium

| You see | Meaning | What to do |
|---|---|---|
| Server did not answer at all | No reply after several attempts | Check its address, your connection and your VPN |
| Server did not answer `example.com` | It may block the name | Check again, or use another server |
| Server replied with an error for `example.com` | It is there, but could not find out | Try later, or use another server |
| Servers disagree about whether `example.com` exists | One finds it, the other does not | Use the one that finds it. For a work name, connect the VPN |
| Servers keep giving different answers | The answer flips back and forth | Use another server |
| Server doesn't answer names that don't exist | Mistyped names make programs wait | Update the router, or use another server |
| Server gives an address inside your network, but the internet has a public one | Normal for work, suspicious for a bank | If it is not a work or home name, type no password there |
| Server does not answer questions about IPv6 addresses | Websites can open seconds late | Update the router |
| The hosts file has its own address, different from every server's | An old line, or one from your work | If you do not know it and the site fails, delete the line |

### Minor, and notes

| You see | Meaning | What to do |
|---|---|---|
| Could not confirm the addresses of `example.com` | Addresses differ and not every one could prove itself in time | Ignore it if the website opens |
| Server did not always answer `example.com` | Questions got lost, as on weak Wi-Fi | Move closer to the router and check again |
| No server found an address for `example.com` | Probably a typing mistake | Check the spelling |
| Server blocks `example.com` | An ad blocker or filter | Nothing if it is yours, else allow the website there |
| Server keeps giving an old address | The website moved and this server has not noticed | Restart the router, or wait |
| Server reuses a saved answer | Old copy, still the right address | Nothing |
| Slow answers from Server | Websites start late | Use a faster server |
| The encrypted server could not be reached | The network blocks it | Nothing. Changed answers cannot be detected then |
| Your network or VPN has its own address for `example.com` | A normal work or home name | Nothing |
| Server only answers names of its own network | Normal for a VPN such as Tailscale | Nothing |

The hosts file on Windows is `C:\Windows\System32\drivers\etc\hosts`. The program reads it and never changes it.

## Compare VPN off with VPN on

The page checks how things are now. To compare two situations, record each in a file and then compare the files.

1. Open the folder with `dnsrel.exe`.
2. Click the address bar at the top of the window, type `cmd` and press Enter. A black window opens in that folder.
3. **Turn the VPN off.** Copy this line, but put the name that gives you trouble at the end:

```
dnsrel.exe probe -vantage vpn-off -resolver system -out off.jsonl example.com
```

4. **Turn the VPN on**, wait until it says connected, and run:

```
dnsrel.exe probe -vantage vpn-on -resolver system -out on.jsonl example.com
```

5. Compare:

```
dnsrel.exe compare -format html off.jsonl on.jsonl > report.html
```

6. Go back to the folder and open `report.html`.

If the difference is intended in your company, the report still calls it unexpected until you describe it in a policy file. How: `docs/adding-a-vantage-point.md`.

## Common errors and fixes

### Messages in the black window

| Message | Fix |
|---|---|
| dnsrel.exe was not found next to this file | You started it inside the zip. Use **Extract All...** first |
| Could not open your browser. Open this address yourself | Copy the address next to it into your browser |
| The address does not end with 9553 | Nothing: that number was busy, so the program took another. Use the address it shows |
| dnsrel stopped with an error | Open `cmd` in the folder as above and run `dnsrel.exe selftest` |

### Messages on the page

| Message | Fix |
|---|---|
| Lost contact with the program. Is its window still open? | The black window was closed. Start `START_DNSREL.bat` again |
| Add at least one website | The list is empty. Type a name or click **Use popular sites** |
| 50 websites at most | Remove some |
| "..." is not a website name | Write it like `example.com` |
| Pick between 2 and 6 DNS servers | One server has nothing to be compared with |
| "..." is not an address | Write it like `9.9.9.9`, `192.168.1.1:5353` or `tls://9.9.9.9` |
| A check is already running | Another tab is checking. Wait or press **Stop** there |
| Could not load the setup. Reload the page | Press F5. If it stays, start the program again |
| Could not find this computer's DNS servers, or your router | Add the address by hand |

### Things that look wrong but are normal

- **Cloudflare and Google do not answer at work.** Many companies block public DNS servers.
- **A work name is missing at Cloudflare.** Public servers do not know private names.
- **"Your DNS is fine", but the website does not open.** Then the problem is not DNS: the website itself, a firewall or the browser.

## Commands for experts

Type them in `cmd` in the program's folder. On Linux, write `./dnsrel` or `go run ./cmd/dnsrel` instead of `dnsrel.exe`.

```
dnsrel.exe selftest
dnsrel.exe demo
dnsrel.exe check -vantage cf=1.1.1.1:53 -vantage quad9=9.9.9.9:53 -interval 2s example.com
dnsrel.exe version
dnsrel.exe help
```

| Command | What it does |
|---|---|
| `selftest` | Checks that the program works on this computer. The last line must say that all required checks passed |
| `demo` | A complete offline example with nine planted situations |
| `check` | Asks two or more servers and compares them |
| `version` | Shows the version |
| `help` | Shows every command |

All commands, live monitoring and the policy file are described in `docs/REFERENCE.md`.
