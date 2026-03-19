# ColdVault

A Stacks smart contract that rates digital-asset custody providers across three security dimensions: key-management practices, audit frequency, and incident-response posture. Whitelisted reviewers submit per-dimension scores that are aggregated into a weighted composite rating stored entirely on-chain.

---

## Table of Contents

- [Overview](#overview)
- [Scoring Model](#scoring-model)
- [Roles](#roles)
- [Features](#features)
- [Contract Functions](#contract-functions)
  - [Owner Administration](#owner-administration)
  - [Provider Management](#provider-management)
  - [Rating Submission and Updates](#rating-submission-and-updates)
  - [Read-Only Queries](#read-only-queries)
- [Error Reference](#error-reference)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Running Tests](#running-tests)
- [Deployment](#deployment)
- [Usage Examples](#usage-examples)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## Overview

ColdVault provides a transparent, tamper-resistant registry of custody provider security ratings. A contract owner manages a whitelist of qualified reviewers. Each reviewer may submit one rating per provider, broken down into three scored dimensions. Aggregate averages are maintained incrementally so any caller can read up-to-date scores without iterating over individual ratings.

---

## Scoring Model

Each dimension is scored on an integer scale from 1 (lowest) to 10 (highest).

| Dimension | Description | Weight |
|---|---|---|
| Key-Management Security | Quality of key-management practices: HSMs, MPC, cold storage | 40 |
| Audit Frequency | Frequency and rigor of third-party security audits | 30 |
| Incident Response | Maturity of incident-response procedures and historical track record | 30 |

The composite weighted score for a single rating is computed as:

```
weighted = (key_mgmt * 40) + (audit * 30) + (incident * 30)
```

The provider's aggregate score is the arithmetic mean of all reviewers' weighted scores. The maximum possible aggregate is 1000 (a perfect 10 across all dimensions from every reviewer). Dimension averages returned by `get-provider-average-scores` are scaled by 100 to preserve two decimal places of precision for off-chain consumption.

---

## Roles

| Role | Description |
|---|---|
| contract-owner | The deploying principal. Can add or remove reviewers, pause the contract, and activate or deactivate providers. |
| reviewer | A whitelisted principal authorized to register providers and submit or update ratings. |
| public | Any principal may call all read-only functions to inspect providers and scores. |

---

## Features

- Whitelisted reviewer system managed exclusively by the contract owner
- Provider registry with unique name enforcement and auto-incrementing numeric IDs
- Per-reviewer, per-provider ratings covering three security dimensions
- One rating per reviewer per provider with the ability to update existing ratings
- Incremental aggregate tracking: sums and weighted totals are updated on every write, eliminating the need for iteration at query time
- Dimension-level average scores scaled by 100 for off-chain decimal precision
- Provider activation and deactivation to block new ratings without deleting historical data
- Global pause switch that halts all state-changing operations

---

## Contract Functions

### Owner Administration

#### `set-paused`

```
(set-paused (paused bool)) -> (response bool uint)
```

Pauses or unpauses the contract. When paused, all public functions that modify state return `ERR-PAUSED`. Read-only functions remain available at all times.

- **paused** - `true` to pause, `false` to resume
- **Caller** - contract owner only

---

#### `add-reviewer`

```
(add-reviewer (reviewer principal)) -> (response principal uint)
```

Adds a principal to the reviewer whitelist. The principal must not already be a reviewer.

- **reviewer** - the principal to whitelist
- **Caller** - contract owner only

---

#### `remove-reviewer`

```
(remove-reviewer (reviewer principal)) -> (response principal uint)
```

Removes a principal from the reviewer whitelist. The principal must currently be a reviewer. Existing ratings submitted by a removed reviewer are preserved.

- **reviewer** - the principal to remove
- **Caller** - contract owner only

---

### Provider Management

#### `register-provider`

```
(register-provider (name (string-ascii 64)) (description (string-ascii 256))) -> (response uint uint)
```

Registers a new custody provider and initializes its aggregate record. Provider names must be unique and non-empty. Returns the new provider's numeric ID.

- **name** - unique display name, maximum 64 ASCII characters
- **description** - free-text description, maximum 256 ASCII characters
- **Caller** - contract owner or any whitelisted reviewer

---

#### `deactivate-provider`

```
(deactivate-provider (provider-id uint)) -> (response uint uint)
```

Marks a provider as inactive, preventing new ratings from being submitted. Existing ratings and aggregate data are retained.

- **provider-id** - the numeric ID of the provider to deactivate
- **Caller** - contract owner only

---

#### `reactivate-provider`

```
(reactivate-provider (provider-id uint)) -> (response uint uint)
```

Restores an inactive provider to active status, allowing new ratings to be submitted again.

- **provider-id** - the numeric ID of the provider to reactivate
- **Caller** - contract owner only

---

### Rating Submission and Updates

#### `submit-rating`

```
(submit-rating
  (provider-id    uint)
  (key-mgmt-score uint)
  (audit-score    uint)
  (incident-score uint)
  (notes          (string-ascii 512))) -> (response uint uint)
```

Submits a new rating for a provider. Each reviewer may submit exactly one rating per provider. All three scores must be integers between 1 and 10 inclusive. The provider must be active. Aggregate totals are updated atomically in the same transaction.

- **provider-id** - numeric ID of the provider being rated
- **key-mgmt-score** - key-management security score (1-10)
- **audit-score** - audit frequency and rigor score (1-10)
- **incident-score** - incident-response posture score (1-10)
- **notes** - optional supporting commentary, maximum 512 ASCII characters
- **Caller** - any whitelisted reviewer who has not yet rated this provider

---

#### `update-rating`

```
(update-rating
  (provider-id    uint)
  (key-mgmt-score uint)
  (audit-score    uint)
  (incident-score uint)
  (notes          (string-ascii 512))) -> (response uint uint)
```

Replaces the caller's existing rating for a provider. The reviewer must have previously submitted a rating for this provider. The original submission timestamp is preserved; `last-updated-at` is set to the current block height. Aggregate totals are adjusted by subtracting the old values and adding the new values.

- **provider-id** - numeric ID of the provider being re-rated
- **key-mgmt-score** - updated key-management security score (1-10)
- **audit-score** - updated audit frequency and rigor score (1-10)
- **incident-score** - updated incident-response posture score (1-10)
- **notes** - updated supporting commentary, maximum 512 ASCII characters
- **Caller** - any whitelisted reviewer who has already rated this provider

---

### Read-Only Queries

#### `get-provider`

```
(get-provider (provider-id uint)) -> (optional { name, description, registered-by, registered-at, active })
```

Returns the full provider record for the given numeric ID, or `none` if no provider exists with that ID.

---

#### `get-provider-by-name`

```
(get-provider-by-name (name (string-ascii 64))) -> (optional { name, description, registered-by, registered-at, active })
```

Returns the full provider record looked up by display name, or `none` if no provider exists with that name.

---

#### `get-provider-id-by-name`

```
(get-provider-id-by-name (name (string-ascii 64))) -> (optional uint)
```

Resolves a provider display name to its numeric ID, or `none` if the name is not registered.

---

#### `get-rating`

```
(get-rating (provider-id uint) (reviewer principal)) -> (optional { key-mgmt-score, audit-score, incident-score, notes, submitted-at, last-updated-at })
```

Returns the rating submitted by a specific reviewer for a specific provider, or `none` if no rating exists.

---

#### `get-provider-aggregates`

```
(get-provider-aggregates (provider-id uint)) -> (optional { rating-count, key-mgmt-sum, audit-sum, incident-sum, weighted-score-sum })
```

Returns the raw aggregate sums for a provider. Useful for off-chain verification of computed averages.

---

#### `get-provider-score`

```
(get-provider-score (provider-id uint)) -> (optional uint)
```

Returns the mean weighted score across all reviewers. The value is on a scale of 0-1000 where 1000 represents a perfect score. Returns `none` if no ratings have been submitted.

To convert to a 0-10 scale, divide by 100.

---

#### `get-provider-average-scores`

```
(get-provider-average-scores (provider-id uint)) -> (optional { avg-key-mgmt-x100, avg-audit-x100, avg-incident-x100, avg-weighted-x100, rating-count })
```

Returns per-dimension average scores scaled by 100 to expose two decimal places of precision without floating-point arithmetic. Returns `none` if no ratings have been submitted.

To convert any value to its decimal equivalent, divide by 100. Example: `avg-key-mgmt-x100 = 875` corresponds to an average key-management score of 8.75.

---

#### `get-total-providers`

```
(get-total-providers) -> uint
```

Returns the total number of providers ever registered, including currently inactive providers.

---

#### `is-contract-paused`

```
(is-contract-paused) -> bool
```

Returns `true` if the contract is currently paused, `false` otherwise.

---

#### `is-whitelisted-reviewer`

```
(is-whitelisted-reviewer (principal-to-check principal)) -> bool
```

Returns `true` if the given principal is a whitelisted reviewer, `false` otherwise.

---

#### `get-contract-owner`

```
(get-contract-owner) -> principal
```

Returns the principal that deployed the contract.

---

## Error Reference

| Constant | Code | Condition |
|---|---|---|
| ERR-NOT-OWNER | u100 | Caller is not the contract owner |
| ERR-NOT-REVIEWER | u101 | Caller is not a whitelisted reviewer |
| ERR-ALREADY-REVIEWER | u102 | Principal is already a whitelisted reviewer |
| ERR-NOT-REVIEWER-FOUND | u103 | Principal to remove is not a reviewer |
| ERR-PROVIDER-EXISTS | u104 | A provider with the given name already exists |
| ERR-PROVIDER-NOT-FOUND | u105 | No provider exists with the given ID |
| ERR-INVALID-SCORE | u106 | Score is outside the 1-10 inclusive range |
| ERR-PAUSED | u107 | Contract is paused |
| ERR-INVALID-NAME | u108 | Provider name is an empty string |
| ERR-ALREADY-RATED | u110 | Reviewer has already submitted a rating for this provider |
| ERR-RATING-NOT-FOUND | u111 | No rating exists for the given provider and reviewer |
| ERR-PROVIDER-INACTIVE | u112 | Provider is deactivated; new ratings cannot be submitted |

---

## Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) 2.0 or later
- [Node.js](https://nodejs.org/) 18 or later (for the Clarinet test runner)
- A funded Stacks wallet for mainnet or testnet deployment

---

## Installation

**1. Install Clarinet**

Using Homebrew on macOS:

```
brew install clarinet
```

On Linux or Windows, download the latest release binary from the [Clarinet releases page](https://github.com/hirosystems/clarinet/releases) and add it to your PATH.

Verify the installation:

```
clarinet --version
```

**2. Clone the repository**

```
git clone https://github.com/your-org/coldvault.git
cd coldvault
```

**3. Verify the project structure**

```
clarinet check
```

This command type-checks all Clarity contracts defined in `Clarinet.toml` and reports any syntax or type errors.

---

## Running Tests

Execute the full test suite with:

```
clarinet test
```

To run a specific test file:

```
clarinet test tests/coldvault_test.ts
```

To open an interactive Clarity REPL preloaded with the contract:

```
clarinet console
```

Inside the console you can call any function directly:

```clarity
(contract-call? .coldvault get-total-providers)
```

---

## Deployment

### Testnet

**1. Configure your deployer wallet**

Add your mnemonic to `settings/Testnet.toml` under the `[accounts.deployer]` section, or export it as an environment variable accepted by your deployment tooling.

**2. Deploy with Clarinet**

```
clarinet deployments apply --testnet
```

Clarinet reads `deployments/default.testnet-plan.yaml`, signs the transaction with the deployer account, and broadcasts it to the Stacks testnet. The contract address will be printed on success.

**3. Confirm deployment**

Visit the [Hiro Explorer](https://explorer.hiro.so/?chain=testnet) and search for your deployer address to verify the contract is deployed.

### Mainnet

**1. Audit the contract**

Before mainnet deployment, obtain an independent security audit of the contract code.

**2. Configure your deployer wallet**

Add your mainnet account credentials to `settings/Mainnet.toml`. Ensure the account holds enough STX to cover transaction fees.

**3. Deploy**

```
clarinet deployments apply --mainnet
```

Review the deployment plan that Clarinet prints before confirming. The contract address takes the form:

```
SP<DEPLOYER_ADDRESS>.coldvault
```

**4. Bootstrap the contract**

After deployment, the contract owner should perform initial setup:

```clarity
;; Add the first reviewer
(contract-call? 'SP<OWNER>.coldvault add-reviewer 'SP<REVIEWER_PRINCIPAL>)

;; Register the first provider (callable by owner or reviewer)
(contract-call? 'SP<OWNER>.coldvault register-provider "ProviderName" "Provider description text")
```

---

## Usage Examples

The examples below use Clarinet console syntax. Replace principals and IDs with real values for testnet or mainnet use.

**Add a reviewer**

```clarity
(contract-call? .coldvault add-reviewer 'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG)
```

**Register a provider**

```clarity
(contract-call? .coldvault register-provider
  "VaultCo"
  "Enterprise-grade MPC custody with SOC 2 Type II certification")
```

**Submit a rating**

```clarity
(contract-call? .coldvault submit-rating
  u1       ;; provider-id
  u9       ;; key-mgmt-score
  u8       ;; audit-score
  u7       ;; incident-score
  "Strong HSM usage and quarterly audits. Incident runbooks could be more detailed.")
```

**Read the composite score for provider 1**

```clarity
(contract-call? .coldvault get-provider-score u1)
;; Returns (some u820)  ->  820 / 100 = 8.20 out of 10
```

**Read per-dimension averages for provider 1**

```clarity
(contract-call? .coldvault get-provider-average-scores u1)
;; Returns (some { avg-key-mgmt-x100: u900, avg-audit-x100: u800,
;;                 avg-incident-x100: u700, avg-weighted-x100: u820,
;;                 rating-count: u1 })
```

**Look up a provider by name**

```clarity
(contract-call? .coldvault get-provider-by-name "VaultCo")
```

**Pause the contract**

```clarity
(contract-call? .coldvault set-paused true)
```

---

## Security Considerations

- **Owner key custody** - The deploying principal holds exclusive authority to add reviewers, pause the contract, and deactivate providers. Use a hardware wallet or multisig setup for the owner key.
- **Reviewer trust** - Reviewers are fully trusted to submit honest ratings. Compromised or colluding reviewers cannot be prevented on-chain; governance processes should govern whitelist additions.
- **Score immutability** - A reviewer can update their rating at any time. Off-chain applications should track rating history via transaction events if auditability of changes is required.
- **No rating deletion** - Ratings cannot be deleted, only updated. Deactivating a provider prevents new ratings but does not erase historical ones.
- **Integer arithmetic** - Clarity performs integer division. Aggregate scores and averages lose fractional remainders. The x100 scaling in `get-provider-average-scores` mitigates but does not eliminate rounding.
- **Provider nonce** - The `provider-nonce` variable is monotonically increasing and is never reset. IDs are permanent even if a provider is deactivated.

---

## License

This project is released under the MIT License. See [LICENSE](LICENSE) for details.