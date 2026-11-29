# SPDX-License-Identifier: GPL-3.0-or-later
"""D-Bus names and interface shared by the root helper and the agent.

Structured data travels as JSON strings to keep the interface small and
versionable. Passphrases are sent only in method calls (unicast to the
helper), never in signals, which every client on the bus can observe.
"""

BUS_NAME = 'io.github.un1tz3r0.SystemdCryptAutomount.Helper'
OBJECT_PATH = '/io/github/un1tz3r0/SystemdCryptAutomount/Helper'
INTERFACE = 'io.github.un1tz3r0.SystemdCryptAutomount.Helper1'

ACTION_MOUNT = 'io.github.un1tz3r0.SystemdCryptAutomount.Helper.mount'
ACTION_MOUNT_WRITABLE = 'io.github.un1tz3r0.SystemdCryptAutomount.Helper.mount-writable'
ACTION_EJECT = 'io.github.un1tz3r0.SystemdCryptAutomount.Helper.eject'
ACTION_KILL_OTHERS = 'io.github.un1tz3r0.SystemdCryptAutomount.Helper.kill-other-users'

XML = f"""
<node>
  <interface name="{INTERFACE}">
    <!-- JSON list of candidate and active drives. -->
    <method name="GetDrives"><arg type="s" name="drives" direction="out"/></method>
    <!-- Jobs: each returns a job id; progress and the result arrive as signals. -->
    <method name="Inspect">
      <arg type="s" name="id" direction="in"/><arg type="s" name="job" direction="out"/>
    </method>
    <method name="Unlock">
      <arg type="s" name="id" direction="in"/>
      <arg type="s" name="passphrase" direction="in"/>
      <arg type="a{{sv}}" name="options" direction="in"/>
      <arg type="s" name="job" direction="out"/>
    </method>
    <method name="Release">
      <arg type="s" name="id" direction="in"/><arg type="s" name="job" direction="out"/>
    </method>
    <method name="Eject">
      <arg type="s" name="id" direction="in"/>
      <arg type="b" name="kill" direction="in"/>
      <arg type="s" name="job" direction="out"/>
    </method>
    <!-- JSON list of processes using a mounted drive. -->
    <method name="GetUsers">
      <arg type="s" name="id" direction="in"/><arg type="s" name="users" direction="out"/>
    </method>
    <signal name="DrivesChanged"/>
    <signal name="DriveRemoved"><arg type="s" name="id"/></signal>
    <signal name="JobProgress">
      <arg type="s" name="job"/><arg type="d" name="fraction"/><arg type="s" name="message"/>
    </signal>
    <signal name="JobFinished">
      <arg type="s" name="job"/><arg type="b" name="ok"/><arg type="s" name="code"/>
      <arg type="s" name="message"/><arg type="s" name="result"/>
    </signal>
  </interface>
</node>
"""
