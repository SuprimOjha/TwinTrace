<div align="center">

<img src="assets/cluster_logo.png" alt="TwinTrace logo" width="180">

# TwinTrace

### Your Data. Your Privacy. Your Right.

A cybersecurity tool that uncovers hidden personal data leakage in web applications.

![Status](https://img.shields.io/badge/Status-Prototype-blue)
![Domain](https://img.shields.io/badge/Domain-Cybersecurity-red)
![Focus](https://img.shields.io/badge/Focus-Digital_Privacy-green)

![React](https://img.shields.io/badge/React-20232A?logo=react&logoColor=61DAFB)
![Node.js](https://img.shields.io/badge/Node.js-339933?logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express.js-000000?logo=express&logoColor=white)
![Playwright](https://img.shields.io/badge/Playwright-2EAD33)
![Vite](https://img.shields.io/badge/Vite-646CFF?logo=vite&logoColor=white)

[Overview](#overview) •
[Features](#key-features) •
[How It Works](#how-it-works) •
[Tech Stack](#tech-stack) •
[Roadmap](#roadmap)

</div>


---

## Overview

**TwinTrace** is a digital privacy auditing tool that detects potentially unauthorized sharing of personal information within web applications. It acts as a digital watchdog, revealing hidden data transfers to promote transparency and trust.

## The Problem

People share personal information such as email addresses and phone numbers online every day, often without knowing:

- Where their information goes
- Who receives it
- Whether it is shared without permission
- How websites hide these data transfers

## Our Solution

Instead of only searching for visible personal information, TwinTrace uses **differential testing**. It runs multiple controlled sessions with different synthetic data and compares the network activity. This helps identify suspicious transfers, even when the data is encoded or obfuscated.

## Key Features

| Feature | Description |
|---|---|
| **Data Leakage Detection** | Identifies potentially unauthorized personal data transfers |
| **Automated Testing** | Performs controlled browser experiments |
| **Network Analysis** | Monitors outgoing network requests |
| **Hidden Data Detection** | Helps identify transformed or obfuscated data flows |
| **Privacy Reporting** | Presents clear, understandable audit results |
| **Synthetic Data Testing** | Uses dummy data instead of real personal details |

## How It Works

```mermaid
flowchart LR
    A[Generate dummy data] --> B[Interact with website]
    B --> C[Monitor network traffic]
    C --> D[Compare sessions]
    D --> E[Identify suspicious transfers]
    E --> F[Generate audit report]
```

## Audit Results

| Result | Meaning |
|:---:|---|
| ✅ **PASS** | No unauthorized data transfer detected during testing |
| ❌ **FAIL** | Evidence of an unauthorized data transfer detected |
| ⚠️ **UNCERTAIN** | Further investigation is required |

## Tech Stack

| Layer | Technology |
|---|---|
| Frontend | React, Vite |
| Backend | Node.js, Express.js |
| Browser Automation | Playwright |

## Applications

- Web application security testing
- Personal data privacy auditing
- Third-party data sharing analysis
- Privacy-focused software development
- Digital safety awareness

## Project Status

TwinTrace is a **proof-of-concept prototype** that demonstrates personal data leakage detection in controlled testing environments.

## Roadmap

- [ ] Real-world website privacy auditing
- [ ] Browser extension integration
- [ ] Interactive data flow visualization
- [ ] Support for more personal information types
- [ ] Automated privacy reports
- [ ] Integration with security testing pipelines

## Ethical Use

TwinTrace is intended for **defensive cybersecurity, authorized testing, and privacy protection** only. It uses synthetic personal information to minimize privacy risks during testing.

## Our Vision

A digital world where people have greater transparency, awareness, and control over their personal information.

---
## In Simple Language

## Features 
- Protect your personal data from leak and spread. <br>
- Identify which type of data is taken by the websites. <br>
- Warns you about abnormal things form the website. <br>

## why TwinTrace
- It protect and warns you. Preventing the data leak and data selling.
- It let now which type of data is access by the websites and it is safe to login or not.
- Easy to use and the extenstion make it more accessable in the use of dayilylife.
- Protect your personal data and find which type of data is taken by the webpages before you login the page.

<div align="center">

**TwinTrace: Because what happens to your data should never be a secret.**

</div>
