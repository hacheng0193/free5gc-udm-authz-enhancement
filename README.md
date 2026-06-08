# UDM SDM Authorization Enhancement for Free5GC

This project implements a security enhancement for the Free5GC Unified Data Management (UDM) component to mitigate the UDM SDM over-authorization vulnerability reported in Free5GC Issue #874.

The enhancement introduces fine-grained authorization control based on NF (Network Function) identity and allowed HTTP operations, preventing unauthorized NFs from creating, modifying, or deleting SDM subscriptions even when they possess a valid OAuth access token.

---

## Repository Structure

```text
.
├── README.md
├── docker-compose.yaml
├── reproduce_issue.sh
├── test_udm_sdm_authz_matrix_compact.sh
├── authorized_nfs.json
└── udm/
```

| File                                   | Description                                                        |
| -------------------------------------- | ------------------------------------------------------------------ |
| `udm/`                                 | Modified UDM source code implementing authorization enforcement    |
| `authorized_nfs.json`                  | Authorization whitelist configuration                              |
| `reproduce_issue.sh`                   | Script to reproduce the original vulnerability                     |
| `test_udm_sdm_authz_matrix_compact.sh` | Script to validate authorization behavior before and after the fix |
| `docker-compose.yaml`                  | Example compose configuration using the custom UDM image           |

---

# Background

In the original Free5GC implementation, authorization for the Nudm-SDM service relies primarily on OAuth scopes.

As demonstrated in Free5GC Issue #874, a malicious NF can:

1. Register with NRF.
2. Obtain a valid access token containing the `nudm-sdm` scope.
3. Create, modify, or delete SDM subscriptions belonging to arbitrary subscribers.

Because authorization is only checked at the service-scope level, any NF possessing a valid `nudm-sdm` token can perform privileged SDM subscription operations.

This project introduces an additional authorization layer inside UDM that validates:

* NF Instance ID
* HTTP Method
* Operation Permissions

before allowing SDM subscription management requests.

---

# Environment Setup

## 1. Clone Free5GC Source

To modify and test the UDM component, build the UDM Docker image from local source instead of using the official prebuilt image.

Clone Free5GC into the `base` directory:

```bash
cd base
git clone --recursive -j $(nproc) https://github.com/free5gc/free5gc.git
cd ..
```

---

## 2. Replace UDM Source Code

Replace the original UDM implementation with the modified version provided in this repository.

Target location:

```bash
free5gc-compose/base/free5gc/NFs/UDM
```

Copy the contents of:

```bash
./udm
```

into the Free5GC UDM source directory.

---

## 3. Build the Custom UDM Image

After applying the modifications, rebuild UDM:

```bash
make udm
```

---

## 4. Configure Docker Compose

Modify the UDM service definition in `docker-compose.yaml`.

Replace the official image:

```yaml
image: free5gc/udm:v4.2.2
```

with a locally built image:

```yaml
build:
  context: ./nf_udm
  args:
    DEBUG_TOOLS: "false"

command: ./udm -c ./config/udmcfg.yaml
```

This ensures Free5GC uses the customized UDM implementation.

---

## 5. Configure Authorization Rules

Copy the authorization policy file:

```bash
authorized_nfs.json
```

to:

```bash
free5gc-compose/config/
```

Mount the file into the UDM container:

```yaml
# free5gc-udm
volumes:
  - ./config/udmcfg.yaml:/free5gc/config/udmcfg.yaml
  - ./cert:/free5gc/cert
  - ./config/authorized_nfs.json:/free5gc/config/authorized_nfs.json
```

---

## 6. Restart Free5GC

Apply the changes:

```bash
docker compose down
docker compose up -d
```

The customized UDM container will now replace the original Free5GC UDM instance.

---

# Authorization Policy

Authorization rules are defined in:

```json
{
  "instances": {
    "b84c4f0a-6010-4972-8480-e44e625b9ee1": [
      "POST",
      "PATCH",
      "DELETE"
    ],
    "b84c4f0a-6010-4972-8480-e44e625b9ee2": [
      "POST",
      "DELETE"
    ],
    "b84c4f0a-6010-4972-8480-e44e625b9ee3": [
      "PATCH"
    ]
  }
}
```

Each NF Instance ID is associated with a list of allowed SDM subscription operations.

---

# Reproducing the Original Vulnerability

Use:

```bash
./reproduce_issue.sh
```

This script reproduces the behavior described in Free5GC Issue #874.

Expected vulnerable behavior:

* Any NF with a valid `nudm-sdm` token can:

  * Create subscriptions
  * Modify subscriptions
  * Delete subscriptions

regardless of NF identity.

---

# Authorization Matrix Demo

The validation script supports two modes.

## Vulnerable Version

```bash
./test_udm_sdm_authz_matrix_compact.sh --mode before
```

Expected result:

| Operation | Result  |
| --------- | ------- |
| POST      | Allowed |
| PATCH     | Allowed |
| DELETE    | Allowed |

Any NF possessing a valid token can perform all operations.

---

## Fixed Version

```bash
./test_udm_sdm_authz_matrix_compact.sh --mode after
```

Expected result:

| NF Instance | POST | PATCH | DELETE |
| ----------- | ---- | ----- | ------ |
| NF-1        | ✓    | ✓     | ✓      |
| NF-2        | ✓    | ✗     | ✓      |
| NF-3        | ✗    | ✓     | ✗      |

UDM enforces authorization according to the configured policy.

Unauthorized operations return:

```http
403 Forbidden
```

---

# Security Improvement

The modified UDM introduces:

* NF identity verification
* Fine-grained operation authorization
* Method-level access control
* Defense-in-depth protection beyond OAuth scope validation

This prevents valid but unauthorized NFs from manipulating SDM subscription resources and mitigates the over-authorization vulnerability identified in Free5GC Issue #874.

---

# Reference

* Free5GC Issue #874
  https://github.com/free5gc/free5gc/issues/874

* Free5GC Project
  https://github.com/free5gc/free5gc

* Free%GC Compose
  https://github.com/free5gc/free5gc-compose

# Contributor
- Heng-An Cheng
- Wei Yu Ng  