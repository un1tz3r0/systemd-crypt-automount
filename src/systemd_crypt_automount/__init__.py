# SPDX-License-Identifier: GPL-3.0-or-later
"""Backup-drive mounter: a root D-Bus helper plus a user-session agent.

``model`` and ``ops`` must stay free of GTK and of anything outside this
package: they are copied into a root-owned location and run as root.
"""
