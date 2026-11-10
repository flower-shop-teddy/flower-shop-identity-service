-- Permission cho payment-service (đặt cọc bằng QR).
-- payment:create, payment:cancel, order:payment-callback KHÔNG gán cho role nào của người:
-- chỉ service client (order-service, payment-service) dùng khi gọi nhau.

INSERT INTO permission (code, description) VALUES
    ('payment:read',           'Xem khoản thanh toán, giao dịch ngân hàng'),
    ('payment:manage',         'Duyệt tay đã nhận cọc, xác nhận đã hoàn tiền'),
    ('payment:create',         'Tạo yêu cầu thanh toán cho đơn (chỉ dành cho service)'),
    ('payment:cancel',         'Hủy yêu cầu thanh toán khi đơn hủy / hết hạn (chỉ dành cho service)'),
    ('order:payment-callback', 'Báo đơn đã nhận tiền (chỉ dành cho service)');

INSERT INTO role_permission (role_id, permission_id)
SELECT r.id, p.id FROM role r JOIN permission p ON p.code IN ('payment:read', 'payment:manage')
WHERE r.code IN ('ADMIN', 'SHOP_MANAGER');

INSERT INTO role_permission (role_id, permission_id)
SELECT r.id, p.id FROM role r JOIN permission p ON p.code = 'payment:read'
WHERE r.code = 'SHOP_STAFF';
