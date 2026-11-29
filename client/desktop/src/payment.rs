//! Native checkout contracts. A browser return / QR is never payment success.
use eframe::egui::{Color32, ColorImage};
use remote_link_client::Result;
use remote_link_protocol::Order;
use serde::Deserialize;
use url::Url;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Alipay,
    Wechat,
}
impl Provider {
    pub fn name(self) -> &'static str {
        match self {
            Self::Alipay => "支付宝",
            Self::Wechat => "微信支付",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Self::Alipay => "alipay",
            Self::Wechat => "wechat",
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub providers: Vec<Provider>,
    pub automatic_renewal: bool,
    #[serde(skip)]
    pub manual_providers: Vec<Provider>,
}
impl Options {
    pub fn available(&self) -> &[Provider] {
        if self.manual_providers.is_empty() {
            &self.providers
        } else {
            &self.manual_providers
        }
    }
    pub fn validate(self) -> Result<Self> {
        if self.automatic_renewal
            || self.providers.len() > 2
            || self.providers.len() == 2 && self.providers[0] == self.providers[1]
        {
            return Err("付款选项无效；本产品不支持自动扣款".into());
        }
        Ok(self)
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualCheckout {
    pub order_id: String,
    pub account_id: i64,
    pub amount_cents: u32,
    pub provider: Provider,
    pub payee: String,
    pub image_png: String,
    pub status: String,
    pub order_status: String,
    pub can_pay: bool,
    pub buyer_note: String,
    pub reviewer_note: String,
    pub payment_reference: Option<String>,
    pub submitted_at: Option<i64>,
    pub reviewed_at: Option<i64>,
}
impl ManualCheckout {
    pub fn validate(&self, order: &Order) -> Result<()> {
        if self.order_id != order.id
            || self.account_id != order.account_id
            || self.amount_cents != order.amount_cents
            || !valid_order(&self.order_id)
            || order.currency != "CNY"
            || !matches!(
                self.status.as_str(),
                "awaiting" | "submitted" | "rejected" | "confirmed"
            )
            || !matches!(self.order_status.as_str(), "pending" | "paid" | "cancelled")
            || (self.status == "confirmed") != (self.order_status == "paid")
            || self.payee.is_empty()
            || self.payee.chars().count() > 64
            || self.buyer_note.chars().count() > 200
            || self.reviewer_note.chars().count() > 200
            || [&self.payee, &self.buyer_note, &self.reviewer_note]
                .iter()
                .any(|s| s.chars().any(char::is_control))
            || self
                .payment_reference
                .as_ref()
                .is_some_and(|s| s.len() > 80)
            || self.submitted_at.is_some_and(|t| t < 0)
            || self.reviewed_at.is_some_and(|t| t < 0)
        {
            return Err("人工付款信息与当前订单不符".into());
        }
        Ok(())
    }
    pub fn image(&self) -> Result<ColorImage> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use std::io::Cursor;
        if self.image_png.len() > 55000 {
            return Err("收款码图片过大".into());
        }
        let bytes = STANDARD
            .decode(&self.image_png)
            .map_err(|_| "收款码图片无效")?;
        if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") || bytes.len() > 41000 {
            return Err("收款码图片无效".into());
        }
        let mut reader =
            image::ImageReader::with_format(Cursor::new(bytes), image::ImageFormat::Png);
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(1024);
        limits.max_image_height = Some(1024);
        limits.max_alloc = Some(8 * 1024 * 1024);
        reader.limits(limits);
        let pixels = reader.decode()?.to_rgba8();
        if pixels.width() < 32 || pixels.height() < 32 {
            return Err("收款码图片太小".into());
        }
        Ok(ColorImage::from_rgba_unmultiplied(
            [pixels.width() as usize, pixels.height() as usize],
            pixels.as_raw(),
        ))
    }
}

#[cfg(test)]
pub fn manual_fixture(order: &Order) -> Result<ManualCheckout> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut png = std::io::Cursor::new(Vec::new());
    // Visible, full-size layout fixture; scans to plain test text, never a
    // payment URL. Kept out of release builds and retained installations.
    let code = qrcode::QrCode::new(b"REMOTE LINK TEST ONLY - NO PAYMENT")?;
    let width = (code.width() + 8) * 8;
    let mut pixels = image::RgbImage::from_pixel(width as u32, width as u32, image::Rgb([255; 3]));
    for y in 0..code.width() {
        for x in 0..code.width() {
            if code[(x, y)] == qrcode::Color::Dark {
                for dy in 0..8 {
                    for dx in 0..8 {
                        pixels.put_pixel(
                            ((x + 4) * 8 + dx) as u32,
                            ((y + 4) * 8 + dy) as u32,
                            image::Rgb([0; 3]),
                        );
                    }
                }
            }
        }
    }
    image::DynamicImage::ImageRgb8(pixels).write_to(&mut png, image::ImageFormat::Png)?;
    Ok(ManualCheckout {
        order_id: order.id.clone(),
        account_id: order.account_id,
        amount_cents: order.amount_cents,
        provider: Provider::Alipay,
        payee: "测试收款人 · 非真实收款码".into(),
        image_png: STANDARD.encode(png.into_inner()),
        status: "awaiting".into(),
        order_status: "pending".into(),
        can_pay: true,
        buyer_note: String::new(),
        reviewer_note: String::new(),
        payment_reference: None,
        submitted_at: None,
        reviewed_at: None,
    })
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkout {
    pub provider: Provider,
    pub order_id: String,
    pub amount_cents: u32,
    pub currency: String,
    pub checkout_url: String,
    pub expires_at: i64,
}

pub fn valid_order(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl Checkout {
    pub fn validate(&self, order: &Order, expected: Provider, now: i64) -> Result<()> {
        if !valid_order(&self.order_id)
            || self.order_id != order.id
            || self.provider != expected
            || order.status != "pending"
            || order.currency != "CNY"
            || self.currency != "CNY"
            || self.amount_cents != order.amount_cents
            || !(1..=100_000_000).contains(&self.amount_cents)
            || self.expires_at <= now
            || self.expires_at > now.saturating_add(1800)
            || !self.safe_url()
        {
            return Err("付款信息与订单不一致、已过期或链接不安全，请刷新订单".into());
        }
        Ok(())
    }

    pub fn safe_url(&self) -> bool {
        let limit = 512;
        if self.checkout_url.is_empty()
            || self.checkout_url.len() > limit
            || self.checkout_url.chars().any(char::is_control)
        {
            return false;
        }
        let Ok(url) = Url::parse(&self.checkout_url) else {
            return false;
        };
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return false;
        }
        match self.provider {
            Provider::Alipay => {
                url.scheme() == "https"
                    && url.host_str() == Some("qr.alipay.com")
                    && url.port_or_known_default() == Some(443)
                    && (2..=257).contains(&url.path().len())
                    && url.path()[1..]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                    && url.query().is_none()
            }
            Provider::Wechat => {
                url.scheme() == "weixin"
                    && url.host_str() == Some("wxpay")
                    && url.port().is_none()
                    && url.path().starts_with("/bizpayurl/")
                    && url
                        .query_pairs()
                        .any(|(name, value)| name == "pr" && !value.is_empty())
            }
        }
    }

    pub fn qr(&self) -> Result<ColorImage> {
        if !self.safe_url() {
            return Err("付款二维码无效".into());
        }
        let code =
            qrcode::QrCode::new(self.checkout_url.as_bytes()).map_err(|_| "付款二维码无法生成")?;
        // Four-module quiet zone, integer scaling, no decorative logo. The
        // bytes are provider-verified text, not a downloaded remote image.
        let modules = code.width();
        let scale = 4;
        let width = (modules + 8) * scale;
        if width > 740 {
            return Err("付款二维码过大".into());
        }
        let mut image = ColorImage::new([width, width], vec![Color32::WHITE; width * width]);
        for y in 0..modules {
            for x in 0..modules {
                if code[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            image[((x + 4) * scale + dx, (y + 4) * scale + dy)] = Color32::BLACK;
                        }
                    }
                }
            }
        }
        Ok(image)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn order() -> Order {
        Order {
            id: "a".repeat(64),
            account_id: 1,
            plan_id: "six-months".into(),
            amount_cents: 990,
            max_devices: 3,
            currency: "CNY".into(),
            status: "pending".into(),
            created_at: 1,
            paid_at: None,
            service_days: None,
            service_months: Some(6),
        }
    }
    fn checkout() -> Checkout {
        Checkout {
            provider: Provider::Wechat,
            order_id: "a".repeat(64),
            amount_cents: 990,
            currency: "CNY".into(),
            checkout_url: "weixin://wxpay/bizpayurl/up?pr=offline".into(),
            expires_at: 1200,
        }
    }
    #[test]
    fn prices_and_provider_are_bound_to_the_pending_order_not_a_browser_return() -> Result<()> {
        let value = checkout();
        value.validate(&order(), Provider::Wechat, 1000)?;
        let mut bad = order();
        bad.id = "b".repeat(64);
        assert!(value.validate(&bad, Provider::Wechat, 1000).is_err());
        bad = order();
        bad.status = "paid".into();
        assert!(value.validate(&bad, Provider::Wechat, 1000).is_err());
        bad = order();
        bad.amount_cents = 1;
        assert!(value.validate(&bad, Provider::Wechat, 1000).is_err());
        assert!(value.validate(&order(), Provider::Alipay, 1000).is_err());
        assert!(value.validate(&order(), Provider::Wechat, 1200).is_err());
        assert!(value.validate(&order(), Provider::Wechat, -10000).is_err());
        Ok(())
    }
    #[test]
    fn provider_links_have_exact_origins_and_never_arbitrary_browser_schemes() {
        let mut value = checkout();
        for url in [
            "javascript:alert(1)",
            "https://evil.test",
            "weixin://wxpay.evil/bizpayurl/up?pr=x",
            "weixin://user@wxpay/bizpayurl/up?pr=x",
            "weixin://wxpay/bizpayurl/up?pr=x#fragment",
            "weixin://wxpay:9999/bizpayurl/up?pr=x",
            "weixin://wxpay/bizpayurl/up?pr=",
            "weixin://wxpay/bizpayurl/up?pr=x\n",
        ] {
            value.checkout_url = url.into();
            assert!(!value.safe_url(), "accepted unsafe link");
        }
        value.provider = Provider::Alipay;
        value.checkout_url = "https://qr.alipay.com/offline_fixture".into();
        assert!(value.safe_url());
        for url in [
            "https://openapi.alipay.com/gateway.do?sign=offline",
            "https://qr.alipay.com.evil/qr",
            "https://qr.alipay.com/qr?amount=1",
            "https://qr.alipay.com/qr#fragment",
            "https://qr.alipay.com/qr/other",
            "https://user@qr.alipay.com/qr",
            "https://qr.alipay.com:8443/qr",
            "http://openapi.alipay.com/gateway.do?x=y",
            "https://openapi.alipay.com.evil/gateway.do?x=y",
            "https://user@openapi.alipay.com/gateway.do?x=y",
            "https://openapi.alipay.com:8443/gateway.do?x=y",
            "https://openapi.alipay.com/other?x=y",
            "https://openapi.alipay.com/gateway.do?x=y#f",
        ] {
            value.checkout_url = url.into();
            assert!(!value.safe_url(), "accepted unsafe link");
        }
    }
    #[test]
    fn qr_is_local_bounded_and_has_a_white_quiet_zone() -> Result<()> {
        let image = checkout().qr()?;
        assert_eq!(image.size[0], image.size[1]);
        assert!(image.size[0] <= 740);
        assert!(image.pixels.contains(&Color32::BLACK));
        for x in 0..image.size[0] {
            assert_eq!(image[(x, 0)], Color32::WHITE);
            assert_eq!(image[(x, image.size[0] - 1)], Color32::WHITE);
        }
        assert!(Options {
            providers: vec![Provider::Wechat, Provider::Wechat],
            automatic_renewal: false,
            manual_providers: vec![],
        }
        .validate()
        .is_err());
        assert!(Options {
            providers: vec![],
            automatic_renewal: true,
            manual_providers: vec![],
        }
        .validate()
        .is_err());
        Ok(())
    }

    #[test]
    fn manual_receipt_is_owned_bounded_and_not_an_automatic_success() -> Result<()> {
        let mut value = manual_fixture(&order())?;
        value.validate(&order())?;
        let size = value.image()?.size;
        assert!(size[0] > 180 && size[0] == size[1]);
        value.status = "submitted".into();
        value.validate(&order())?;
        assert_eq!(value.order_status, "pending");
        value.status = "confirmed".into();
        assert!(value.validate(&order()).is_err());
        value.status = "awaiting".into();
        value.amount_cents = 1;
        assert!(value.validate(&order()).is_err());
        value.amount_cents = order().amount_cents;
        value.account_id += 1;
        assert!(value.validate(&order()).is_err());
        value.image_png = "x".repeat(55001);
        assert!(value.image().is_err());
        value.image_png = "PHN2Zy8+".into();
        assert!(value.image().is_err());
        Ok(())
    }
}
