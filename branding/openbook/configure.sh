# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# OpenBook branding configure fragment. Firefox loads this file as a confvars
# file (moz.configure: load_brandvars = load_keyvalue_file(branding_dir,
# "configure.sh")), so it may ONLY set variables declared with confvar() in
# toolkit/moz.configure — exactly the keys upstream branding directories set.
# Everything else about the product identity lives in build/mozconfig/
# mozconfig.linux-x64 (--with-app-name / --with-app-basename) and in
# patches/branding/0003-app-vendor-openbook.patch (MOZ_APP_VENDOR).

# Human-facing product name (title bar, About dialog, OS menus).
MOZ_APP_DISPLAYNAME=OpenBook

# macOS bundle identifier fragment (composed by toolkit/moz.configure).
MOZ_MACBUNDLE_ID=openbook
