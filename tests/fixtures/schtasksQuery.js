// REAL `schtasks /query /tn <task> /fo LIST /v` output, captured from the
// staging Windows box (LAPTOP-6PETB251, PowerShell 5.1, English Windows) on
// 2026-12-08, from a throwaway task driven into each state on purpose.
//
// ⛔ THIS FILE EXISTS BECAUSE A SAMPLE WRITTEN FROM MEMORY MISSED THE DEFECT.
// v2.244.17 decided "is this task running" by testing /\bRunning\b/ over the
// whole blob. BOTH samples below contain the literal word "Running" -- in the
// FIELD NAME `Repeat: Stop If Still Running` -- so an IDLE task read as running
// and every Settings -> Update press answered a false HTTP 409, permanently, on
// the one deploy path production is allowed to use.
//
// ⛔ ASSERT AGAINST THIS, NEVER AGAINST A HAND-WRITTEN SAMPLE. READY is the
// blob that matters: it is the negative case the old code got wrong.
'use strict';

const READY = "Folder: \\\nHostName:                             LAPTOP-6PETB251\nTaskName:                             \\SecVaultFixtureProbe\nNext Run Time:                        N/A\nStatus:                               Ready\nLogon Mode:                           Interactive/Background\nLast Run Time:                        11/30/1999 12:00:00 AM\nLast Result:                          267011\nAuthor:                               LAPTOP-6PETB251\\amrin78\nTask To Run:                          powershell.exe -NonInteractive -Command Start-Sleep -Seconds 90\nStart In:                             N/A\nComment:                              N/A\nScheduled Task State:                 Enabled\nIdle Time:                            Disabled\nPower Management:                     Stop On Battery Mode, No Start On Batteries\nRun As User:                          SYSTEM\nDelete Task If Not Rescheduled:       Disabled\nStop Task If Runs X Hours and X Mins: 72:00:00\nSchedule:                             Scheduling data is not available in this format.\nSchedule Type:                        One Time Only\nStart Time:                           12:00:00 AM\nStart Date:                           12/8/2026\nEnd Date:                             N/A\nDays:                                 N/A\nMonths:                               N/A\nRepeat: Every:                        Disabled\nRepeat: Until: Time:                  Disabled\nRepeat: Until: Duration:              Disabled\nRepeat: Stop If Still Running:        Disabled";

const RUNNING = "Folder: \\\nHostName:                             LAPTOP-6PETB251\nTaskName:                             \\SecVaultFixtureProbe\nNext Run Time:                        N/A\nStatus:                               Running\nLogon Mode:                           Interactive/Background\nLast Run Time:                        12/8/2026 11:35:20 PM\nLast Result:                          267009\nAuthor:                               LAPTOP-6PETB251\\amrin78\nTask To Run:                          powershell.exe -NonInteractive -Command Start-Sleep -Seconds 90\nStart In:                             N/A\nComment:                              N/A\nScheduled Task State:                 Enabled\nIdle Time:                            Disabled\nPower Management:                     Stop On Battery Mode, No Start On Batteries\nRun As User:                          SYSTEM\nDelete Task If Not Rescheduled:       Disabled\nStop Task If Runs X Hours and X Mins: 72:00:00\nSchedule:                             Scheduling data is not available in this format.\nSchedule Type:                        One Time Only\nStart Time:                           12:00:00 AM\nStart Date:                           12/8/2026\nEnd Date:                             N/A\nDays:                                 N/A\nMonths:                               N/A\nRepeat: Every:                        Disabled\nRepeat: Until: Time:                  Disabled\nRepeat: Until: Duration:              Disabled\nRepeat: Stop If Still Running:        Disabled";

module.exports = { READY, RUNNING };
