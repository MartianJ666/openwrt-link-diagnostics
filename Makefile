include $(TOPDIR)/rules.mk
PKG_NAME:=link-diagnostics
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
include $(INCLUDE_DIR)/package.mk

define Package/link-diagnostics
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Private link snapshots and explicit bound network diagnostics
  PKGARCH:=all
  DEPENDS:=+python3-light +curl +ip-full +iw-full
endef

define Build/Compile
endef

define Package/link-diagnostics/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/share/licenses/link-diagnostics
	$(INSTALL_BIN) ./src/link_diagnostics.py $(1)/usr/bin/link-diagnostics
	$(INSTALL_DATA) ./LICENSE $(1)/usr/share/licenses/link-diagnostics/LICENSE
endef
$(eval $(call BuildPackage,link-diagnostics))
