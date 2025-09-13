-- SQLite schema for photography admin system

-- Drop tables if they exist
DROP TABLE IF EXISTS login_attempts;
DROP TABLE IF EXISTS jwt_blacklist;
DROP TABLE IF EXISTS photos;
DROP TABLE IF EXISTS categories;
DROP TABLE IF EXISTS users;

-- Create users table
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    email TEXT,
    is_admin INTEGER NOT NULL DEFAULT 0,
    two_factor_secret TEXT,
    two_factor_enabled INTEGER NOT NULL DEFAULT 0,
    last_login TIMESTAMP,
    last_ip TEXT,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    CONSTRAINT username_length CHECK (length(username) >= 3)
);

-- Create categories table
CREATE TABLE categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    CONSTRAINT name_length CHECK (length(name) >= 1)
);

-- Create photos table
CREATE TABLE photos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT,
    category_id INTEGER,
    featured INTEGER NOT NULL DEFAULT 0,
    views INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    FOREIGN KEY (category_id) REFERENCES categories (id) ON DELETE SET NULL,
    CONSTRAINT title_length CHECK (length(title) >= 1)
);

-- Create JWT blacklist table for logout
CREATE TABLE jwt_blacklist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    jti TEXT NOT NULL UNIQUE,
    blacklisted_at TIMESTAMP NOT NULL
);

-- Create login attempts table for rate limiting
CREATE TABLE login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    success INTEGER NOT NULL DEFAULT 0,
    attempt_time TIMESTAMP NOT NULL
);

-- Create indexes for performance
CREATE INDEX idx_photos_category ON photos(category_id);
CREATE INDEX idx_photos_featured ON photos(featured);
CREATE INDEX idx_photos_created_at ON photos(created_at);
CREATE INDEX idx_login_attempts_username ON login_attempts(username);
CREATE INDEX idx_login_attempts_ip ON login_attempts(ip_address);
CREATE INDEX idx_login_attempts_time ON login_attempts(attempt_time);
CREATE INDEX idx_jwt_blacklist_jti ON jwt_blacklist(jti);

-- Create a trigger to automatically update the updated_at timestamp for users
CREATE TRIGGER update_user_timestamp 
AFTER UPDATE ON users
BEGIN
    UPDATE users SET updated_at = CURRENT_TIMESTAMP WHERE id = NEW.id;
END;

-- Create a trigger to automatically update the updated_at timestamp for categories
CREATE TRIGGER update_category_timestamp 
AFTER UPDATE ON categories
BEGIN
    UPDATE categories SET updated_at = CURRENT_TIMESTAMP WHERE id = NEW.id;
END;

-- Create a trigger to automatically update the updated_at timestamp for photos
CREATE TRIGGER update_photo_timestamp 
AFTER UPDATE ON photos
BEGIN
    UPDATE photos SET updated_at = CURRENT_TIMESTAMP WHERE id = NEW.id;
END;

-- Insert default categories
INSERT INTO categories (name, description, created_at) VALUES 
    ('Medina Moments', 'Capturing the timeless character of Marrakech''s historic medina', CURRENT_TIMESTAMP),
    ('Atlas Expeditions', 'Documenting the majestic landscapes of the Atlas mountains', CURRENT_TIMESTAMP),
    ('Portrait Narratives', 'Revealing authentic stories through compelling human expressions', CURRENT_TIMESTAMP),
    ('Luxury Riads', 'Showcasing the architectural splendor of Marrakech''s finest accommodations', CURRENT_TIMESTAMP),
    ('Desert Compositions', 'Exploring the sublime aesthetics of Moroccan desert landscapes', CURRENT_TIMESTAMP),
    ('Cultural Heritage', 'Documenting the rich traditions and craftsmanship of Moroccan culture', CURRENT_TIMESTAMP);

-- Create a view for photo statistics
CREATE VIEW photo_stats AS
SELECT 
    COUNT(*) AS total_photos,
    SUM(views) AS total_views,
    AVG(views) AS avg_views_per_photo,
    COUNT(DISTINCT category_id) AS used_categories,
    SUM(CASE WHEN featured = 1 THEN 1 ELSE 0 END) AS featured_photos
FROM photos;