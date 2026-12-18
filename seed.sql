INSERT INTO products (name, price, category, stock) VALUES
('ACER Aspire 5', 3500.00, 'Eletrônicos', 5),
('Geladeira Brastemp', 2500.00, 'Eletrodomésticos', 3),
('Desktop Gamer', 6000.00, 'Eletrônicos', 2),
('iPhone 15', 5500.00, 'Eletrônicos', 4),
('Samsung S26', 10000.00, 'Eletrônicos', 3),
('Fogão', 1200.00, 'Eletrodomésticos', 6),
('Cama Queen Ortobom', 1800.00, 'Móveis', 2),
('Tênis Nike Dunk SB', 1000.00, 'Sapatos', 8),
('Rolex', 30000.00, 'Acessórios', 1),
('Boné Lacoste', 300.00, 'Acessórios', 10);

INSERT INTO coupons (code, discount_type, discount_value, active) VALUES
('GO10', 'percentage', 10.0, 1),
('MERCADOGO50', 'fixed', 50.0, 1),
('PROMO20', 'percentage', 20.0, 1);

INSERT INTO users (id, password, name, email, phone, role, address_street, address_number, address_city, address_zip) VALUES
('cliente1', '$2a$10$wgaw86hA3y1A9olC39eCaeLfR7qdba6fGrUd6mk0onK2IJfMOLwSS', 'Cliente Fictício Um', 'cliente1@example.test', '', 'customer', '', '', 'São Paulo', ''),
('cliente2', '$2a$10$wgaw86hA3y1A9olC39eCaeLfR7qdba6fGrUd6mk0onK2IJfMOLwSS', 'Cliente Fictício Dois', 'cliente2@example.test', '', 'customer', '', '', 'São Paulo', ''),
('admin', '$2a$disabled-no-direct-login', 'Administrador do Laboratório', 'admin@example.test', '', 'admin', '', '', 'São Paulo', '');
