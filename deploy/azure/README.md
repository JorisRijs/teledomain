# Teledomain on Azure

One small Debian VM that captures all traffic to its public IP address, with the
database on an Azure Files share.

```
internet ─▶ public IP ─▶ VM (B1ls, 0.5 GB)                   storage account
                         collector ─ spool on local disk ─▶  data/telescope.duckdb
                         nftables: drops all but DNS         (SMB, every 5 minutes)
```

The VM is disposable: changing the binary or `cloud-init.yaml.tftpl` replaces it,
and the database stays. It uses an ephemeral local OS disk (rebootable, not
stop-deallocatable), LZ4 zram plus a fallback swapfile on the local temp SSD,
does not run SSH, and answers no unsolicited packets except DNS queries.

Names under `dns_domains` resolve (A query, UDP or TCP) to the VM's own public
address, which Terraform fills in from `azurerm_public_ip.main`. Queries for
other names are refused. To delegate a domain to
the VM, register `ns1` and `ns2` under it with that address at the registrar,
and set them as its name servers.

## Deploy

Needs Terraform, Docker, and `az login`. Create `terraform.tfvars`:

```hcl
subscription_id     = "..."
operator_ip         = "..."               # your public IPv4 address
ssh_public_key_path = "~/.ssh/id_rsa.pub" # required by Azure, not used
dns_domains         = ["example.org"]     # the domains delegated to the VM
```

```sh
./build.sh
terraform init
terraform apply
```

The Terraform state contains the storage key. Keep it private, and do not lose it.

**`terraform destroy` also deletes the database.** Download it first.

## Get the data

Only `operator_ip` can reach the storage account. If your address changes,
update `terraform.tfvars` and apply again.

```sh
./fetch.sh    # writes data/telescope.duckdb, where .mcp.json expects it
```

A download that coincides with a load (a few seconds every 5 minutes) can be
inconsistent. If DuckDB cannot open the file, download it again.

## Manage the VM

Through the Azure agent, since SSH is off:

```sh
az vm run-command invoke -g rg-sensor -n vm-sensor --command-id RunShellScript \
  --scripts 'journalctl -u teledomain -n 20 --no-pager' --query 'value[0].message' -o tsv
```

Security updates install automatically, but the VM never reboots by itself.
Kernel updates only take effect after a reboot, so do one now and then:

```sh
az vm restart -g rg-sensor -n vm-sensor
```

That gap is visible in the `segments` table. To see whether a reboot is pending,
run `ls /var/run/reboot-required` through the agent as above.

## What is not recorded

Replies to the VM's own traffic arrive on the same interface, so these sources
are excluded: Azure Storage in the VM's region, Azure's platform addresses, the
virtual network, and the Debian mirror (resolved when the collector starts).
`segments.excluded` counts them.
