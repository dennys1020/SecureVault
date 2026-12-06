-- =====================================================================
-- SecureVault - Script de base de datos (MySQL 8+)
-- Ejecutar como root:  mysql -u root -p < securevault.sql
-- Usuarios de demostración: contraseña SecureVault#2026, PIN 246810
-- =====================================================================

DROP DATABASE IF EXISTS securevault;
CREATE DATABASE securevault CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE securevault;

-- ---------------------------------------------------------------------
-- roles
-- ---------------------------------------------------------------------
CREATE TABLE roles (
    id          TINYINT UNSIGNED PRIMARY KEY,
    nombre      VARCHAR(20)  NOT NULL UNIQUE,
    descripcion VARCHAR(200) NOT NULL
) ENGINE = InnoDB;

-- ---------------------------------------------------------------------
-- usuarios: contraseña y PIN solo como hash PBKDF2-HMAC-SHA256 con sal
-- ---------------------------------------------------------------------
CREATE TABLE usuarios (
    id                INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    nombre_usuario    VARCHAR(30)  NOT NULL UNIQUE,
    nombre_completo   VARCHAR(100) NOT NULL,
    id_rol            TINYINT UNSIGNED NOT NULL,
    hash_contrasena   VARCHAR(200) NOT NULL,
    hash_pin          VARCHAR(200) NOT NULL,
    llave_publica     TEXT NULL COMMENT 'RSA X.509 en Base64, la registra el cliente la primera vez',
    activo            TINYINT(1)   NOT NULL DEFAULT 1,
    intentos_fallidos INT UNSIGNED NOT NULL DEFAULT 0,
    bloqueado_hasta   DATETIME NULL,
    fecha_alta        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_usuarios_rol FOREIGN KEY (id_rol) REFERENCES roles (id)
) ENGINE = InnoDB;

-- ---------------------------------------------------------------------
-- ordenes: beneficiario, descripción y documento cifrados con AES-256/GCM
-- ---------------------------------------------------------------------
CREATE TABLE ordenes (
    id                    BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    id_solicitante        INT UNSIGNED  NOT NULL,
    monto                 DECIMAL(12,2) NOT NULL,
    beneficiario_cifrado  TEXT          NOT NULL,
    descripcion_cifrada   TEXT          NOT NULL,
    documento_cifrado     MEDIUMTEXT    NOT NULL,
    hash_documento        CHAR(64)      NOT NULL COMMENT 'SHA-256 del documento en claro',
    marca_tiempo          BIGINT        NOT NULL COMMENT 'ms incluidos en la firma del operador',
    firma_solicitante     TEXT          NOT NULL COMMENT 'SHA256withRSA en Base64',
    huella_firma          CHAR(64)      NOT NULL COMMENT 'SHA-256 de la firma; UNIQUE evita reenvíos',
    estado                ENUM('PENDIENTE','APROBADA','RECHAZADA') NOT NULL DEFAULT 'PENDIENTE',
    id_autorizador        INT UNSIGNED  NULL,
    marca_tiempo_decision BIGINT        NULL,
    firma_autorizador     TEXT          NULL,
    fecha_creacion        DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    fecha_decision        DATETIME      NULL,
    CONSTRAINT uq_ordenes_huella UNIQUE (huella_firma),
    CONSTRAINT chk_ordenes_monto CHECK (monto > 0),
    CONSTRAINT fk_ordenes_solicitante FOREIGN KEY (id_solicitante) REFERENCES usuarios (id),
    CONSTRAINT fk_ordenes_autorizador FOREIGN KEY (id_autorizador) REFERENCES usuarios (id)
) ENGINE = InnoDB;

CREATE INDEX ix_ordenes_estado ON ordenes (estado);

-- Segregación de funciones también en la BD: nadie aprueba sus propias órdenes
DELIMITER $$
CREATE TRIGGER trg_ordenes_segregacion BEFORE UPDATE ON ordenes
FOR EACH ROW
BEGIN
    IF NEW.id_autorizador IS NOT NULL AND NEW.id_autorizador = NEW.id_solicitante THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Segregacion de funciones: no puede autorizar su propia orden';
    END IF;
END$$
DELIMITER ;

-- ---------------------------------------------------------------------
-- tokens_revocados: lista negra por jti (logout)
-- ---------------------------------------------------------------------
CREATE TABLE tokens_revocados (
    jti              CHAR(36)     PRIMARY KEY,
    id_usuario       INT UNSIGNED NOT NULL,
    expira           DATETIME     NOT NULL,
    motivo           VARCHAR(50)  NOT NULL,
    fecha_revocacion DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_tokens_usuario FOREIGN KEY (id_usuario) REFERENCES usuarios (id)
) ENGINE = InnoDB;

-- ---------------------------------------------------------------------
-- bitacora_seguridad: cadena SHA-256
-- hash_actual = SHA-256(hash_anterior|fecha|id_usuario|usuario|accion|resultado|detalle|ip_origen)
-- ---------------------------------------------------------------------
CREATE TABLE bitacora_seguridad (
    id            BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    fecha         VARCHAR(23)  NOT NULL COMMENT 'yyyy-MM-dd HH:mm:ss.SSS tal como se encadenó',
    id_usuario    INT UNSIGNED NULL,
    usuario       VARCHAR(30)  NOT NULL,
    accion        VARCHAR(40)  NOT NULL,
    resultado     VARCHAR(10)  NOT NULL,
    detalle       VARCHAR(500) NOT NULL,
    ip_origen     VARCHAR(45)  NOT NULL,
    hash_anterior CHAR(64)     NOT NULL,
    hash_actual   CHAR(64)     NOT NULL
) ENGINE = InnoDB;

-- =====================================================================
-- Datos
-- =====================================================================
INSERT INTO roles (id, nombre, descripcion) VALUES
  (1, 'OPERADOR',    'Registra y firma solicitudes de órdenes; no puede aprobarlas'),
  (2, 'AUTORIZADOR', 'Verifica la firma del solicitante y aprueba o rechaza con MFA y firma digital'),
  (3, 'AUDITOR',     'Consulta la bitácora y ejecuta la auditoría criptográfica');

INSERT INTO usuarios (id, nombre_usuario, nombre_completo, id_rol, hash_contrasena, hash_pin) VALUES
  (1, 'operador1', 'Ana Torres (Operadora)', 1,
   'pbkdf2_sha256$120000$5tO0GVr9PZ7kaLjdY4i3pw==$CVh5CgEb0qdMaKhaFPeoEEkU6YnsCTXCknitoDv9NSU=',
   'pbkdf2_sha256$120000$PMKrRJKotgrIFU5Gx+U2Bw==$AMndsWavTT89L1W7JcE4KOUp+5fF3wF9SflBoq6sGO4='),
  (2, 'operador2', 'Luis Méndez (Operador)', 1,
   'pbkdf2_sha256$120000$gjhErrqsgiuOt1y4LB5CZg==$5pyfMAblGTpv1kbjCRDLIkMqq4TjpboLJ/FYNL/mDSk=',
   'pbkdf2_sha256$120000$Rd98/e+YV8R96ERUGQpyHw==$yogq1sIjIjXD+TMDSC2N1ecGMRupjdjTcUiGZbVrtEc='),
  (3, 'autorizador1', 'Marta Ruiz (Autorizadora)', 2,
   'pbkdf2_sha256$120000$cNrMtiTW0JhfYF9a864pDw==$reZn44cISMrNhy4WVckN4CQapAn4S6yngpOQsvjBR1I=',
   'pbkdf2_sha256$120000$zV+dHDvc1XMWO9vu+R8fLg==$KHh0MFHvUqRVI5usfGn3+lw5Wcg4RPPV9XIL3iFSCyc='),
  (4, 'autorizador2', 'Jorge Salas (Autorizador)', 2,
   'pbkdf2_sha256$120000$GuqPBi7Ic0PIn3GRLIlQAQ==$7fir5ta++S1FriK1becrc4qfVUacnEOyp45siRARDuQ=',
   'pbkdf2_sha256$120000$hIV/SAiZb+9eiwkf8Qsb7g==$JyUJCryyeP6ympoS0PGUxsb2vlyv+susTvMubfB/jrI='),
  (5, 'auditor1', 'Sofía Herrera (Auditora)', 3,
   'pbkdf2_sha256$120000$2m7nTt+LaixtmL9CJcLHEQ==$LHJxfQ1ZT4IjTl3LixfcOdG+hD3f4M4Lcmaj7D6w24o=',
   'pbkdf2_sha256$120000$H9UMnKXIPOoG2+Yp2T8lAQ==$KmbXAp17J0LOkiMK8bpSpClsS2kKcAlHPgCdh8aY2iI=');

INSERT INTO bitacora_seguridad (fecha, id_usuario, usuario, accion, resultado, detalle, ip_origen, hash_anterior, hash_actual) VALUES
  ('2026-12-05 00:00:00.000', NULL, 'SISTEMA', 'INICIO_BITACORA', 'EXITO', 'Registro génesis de la cadena SHA-256', '127.0.0.1',
   '0000000000000000000000000000000000000000000000000000000000000000',
   '1f82411347de8ca66950ca284e4c737a3fc3bdc72cc700245d263c87f79a4870');

-- Las órdenes de ejemplo se crean con el cliente (deben ir firmadas con la llave privada de cada usuario):
--   java -cp out;mysql-connector-j.jar securevault.core.herramientas.ClienteDePrueba escenario

-- =====================================================================
-- Usuario JDBC de menor privilegio
-- Cambia la contraseña y pásala al servidor en la variable SV_BD_CONTRASENA.
-- =====================================================================
DROP USER IF EXISTS 'sv_core'@'localhost';
CREATE USER 'sv_core'@'localhost' IDENTIFIED BY 'Cambiar_Esta_Contrasena_2026!';

GRANT SELECT                 ON securevault.roles              TO 'sv_core'@'localhost';
GRANT SELECT, INSERT, UPDATE ON securevault.usuarios           TO 'sv_core'@'localhost';
GRANT SELECT, INSERT, UPDATE ON securevault.ordenes            TO 'sv_core'@'localhost';
GRANT SELECT, INSERT, UPDATE ON securevault.tokens_revocados   TO 'sv_core'@'localhost';
GRANT SELECT, INSERT         ON securevault.bitacora_seguridad TO 'sv_core'@'localhost';  -- sin UPDATE ni DELETE
FLUSH PRIVILEGES;

-- Comprobación: debe listar solo los permisos de arriba
SHOW GRANTS FOR 'sv_core'@'localhost';
