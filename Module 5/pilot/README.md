# Stage 3 SMB pilot preparation

The 2 December pilot uses a preinstalled Samba image built with [Dockerfile.smb](Dockerfile.smb) on the GNS3 VM. Select a new project folder when changing the Docker image because existing GNS3 nodes retain their container filesystem. Setup accepts --preinstalled and --clinical. The clinical option runs compact dummy files with existing Module 1 pump and modality actors alongside SMB on one link. Capture --live starts the connected observer. The newer sessions, exclusions and detection limits are recorded in [the laboratory evaluation](../LAB_RESULTS.md).

The runner creates a new UUID-named directory beneath an explicitly selected mounted share. It writes 64 generated 64 KiB dummy files and executes five scenarios in order. Each runs for 60 seconds by default. Every successful operation records its time, file identifier and bytes processed in operations.jsonl. ground-truth.json records scenario bounds, completion status and initial/final hashes.

The mass-modification scenario reads each dummy file and overwrites its content with deterministic pseudorandom bytes. Its ground-truth label is controlled_mass_modification. This is a harmless workload simulation. Labels and filenames are evaluation metadata and stay outside the detector vector. Copies and backups read files through the client and write them back through the mounted share.

## GNS3 run contract

Use a dedicated test workstation and SMB server attached to the hospital capture segment. Assign the server a fixed lab address. Provision a writable pilot share and record the server/client versions, SMB dialect, addresses and capture link. Configure a capture on the workstation's link through the existing GNS3 capture controls. Record a fresh full session for each run. Start capture before mounting the share and stop it after the runner exits and the share disconnects.

Run from the workstation, with Python installed and the share mounted at the chosen path:

```powershell
python workload.py --share Z:\ --output C:\pilot-results\session-001 --duration 60
```

For a Linux workstation the same command accepts a mounted directory:

```sh
python3 workload.py --share /mnt/pilot --output /tmp/pilot-results/session-001 --duration 60
```

The output directory must be new. Keep ground-truth logs on the workstation's local disk. The designated share path must be exclusively the test server's lab share.

Collect at least three development recordings per condition, restarting the session and varying traffic timing and dummy-file parameters between runs. The initial pilot conditions are ordinary SMB, encrypted SMB, and encrypted SMB with concurrent HL7/DICOM medical traffic generated through the existing Module 1 controls. Capture the medical exchanges and corroborate their receipts using the existing evidence workflow.

On Windows, save Get-SmbConnection output during the workload. Verify Dialect and Encrypted for the actual share connection. Confirm encrypted transform traffic in the PCAP. Mark transport_validation and medical_overlap_validation only after their evidence is checked. A local-directory smoke run leaves both pending.

The initial runner uses fixed file count, size and deterministic content. Additional workload profiles and verified SMB deployment remain pending live pilot testing. Every scenario performs repeated operations until its deadline, with document reads paced at 0.1 seconds. Other scenarios run at the filesystem's achievable speed.

## Recording and evaluation

Keep each complete run in one split and group related recordings. Use a canonical scenario manifest alongside the original PCAP. Reserve future independent sessions for transfer testing. Exclude setup and transitions from window labels unless the label policy explicitly accounts for them. Windows that mix benign and modification phases need explicit treatment before scoring.

Current local validation exercised five one-second scenarios with four 1 KiB dummy files. All produced operations, all generated files changed during mass modification, and a pre-existing file retained its contents. Local validation establishes runner behavior.

## Isolated GNS3 encrypted-SMB pilot

`gns3_smb.py` creates a separate GNS3 project with a Samba server and a test client on a dedicated capture link. It does not change the hospital project. The server requires SMB encryption and the client explicitly requests it. The client generates only dummy 4 KiB files. Its five scenarios are document access, bulk copying, backup, batch rename, and controlled mass modification. One interactive `smbclient` session stays open across all scenarios. Scenario and operation labels are written to local metadata, outside the packet feature vector. The GNS3 project manifest is local and contains the management token.

From the repository root, with the GNS3 VM running and `PYTHONPATH` set to the repository root:

```powershell
python 'Module 5/pilot/gns3_smb.py' setup --folder runs/module5-gns3-pilot
python 'Module 5/pilot/gns3_smb.py' status --folder runs/module5-gns3-pilot
python 'Module 5/pilot/gns3_smb.py' capture --folder runs/module5-gns3-pilot --run-name scenario-evaluation-01
python 'Module 5/smb_windows.py' runs/module5-gns3-pilot/scenario-evaluation-01/traffic.pcap --server 10.89.0.2 --tshark 'C:\Program Files\Wireshark\tshark.exe' > runs/module5-gns3-pilot/scenario-evaluation-01/windows.json
python 'Module 5/pilot/summarize_windows.py' runs/module5-gns3-pilot/scenario-evaluation-01 --tshark 'C:\Program Files\Wireshark\tshark.exe' > runs/module5-gns3-pilot/scenario-evaluation-01/window-labels.json
```

Use a new run name for every capture. The capture manifest records its SHA-256 and scenario bounds. The summary checks the digest, completed workload, and encrypted SMB transform frames before assigning a label to a window. A window that overlaps a transition receives `mixed_or_transition` and is not a clean example of either scenario.

The first GNS3 run completed and confirmed encrypted transform frames, but its 656 separate SMB connections were all shorter than 0.18 seconds. It produced no admissible 30-second windows. The corrected persistent-session smoke run lasted 50.38 seconds in one stream and produced one admissible window, with no continuity exclusion.

The first longer run failed during document access after an SMB timeout and a VM network interruption. Its stopped partial capture was recovered, retains a `failed` workload label, and is excluded from clean evaluation. The retry paced operations at 0.15 seconds and completed all five one-minute scenarios. Its 9,905,183-byte capture has SHA-256 `001fe8483c199304824e044d819a63726d472ea8bb6543b4390c215b7fcba0b5`, 20,797 frames, one 300.87-second TCP stream, and 12,936 SMB encrypted transform frames. TShark reports SMB dialect 0x0311 in the negotiate response. The extractor admitted ten 30-second windows without continuity exclusions. Exactly one window fits wholly inside each scenario; five cross a transition and are marked `mixed_or_transition`.

For the five clean windows in scenario order, the local raw features summed to short-exchange counts of 531, 354, 358, 948 and 356. The corresponding server/client payload byte totals were 740,600/29,575, 23,664/741,936, 23,936/750,464, 0/0 and 23,800/746,200. Bulk copy, backup and controlled mass modification look similar under these three aggregate measurements. This single pilot cannot establish ransomware discrimination, a false-positive rate, or a trained model result.

These captures are ignored local artifacts, not held-out evidence. Medical traffic overlap, unencrypted SMB comparison, repeated independent sessions, and detector performance remain pending. The original 60-second local share runner remains available for a future live hospital-integrated test.
