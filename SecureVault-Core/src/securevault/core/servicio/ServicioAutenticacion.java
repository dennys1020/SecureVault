package securevault.core.servicio;

import securevault.core.datos.BitacoraSeguridad;
import securevault.core.datos.RepositorioTokensRevocados;
import securevault.core.datos.RepositorioUsuarios;
import securevault.core.datos.UsuarioRegistrado;
import securevault.core.dominio.LlavePublicaRsa;
import securevault.core.dominio.NombreUsuario;
import securevault.core.dominio.SecretoDeUnSoloUso;
import securevault.core.red.Mensaje;
import securevault.core.seguridad.ExcepcionSeguridad;
import securevault.core.seguridad.HashSecreto;
import securevault.core.seguridad.ReclamosToken;
import securevault.core.seguridad.TokenAcceso;

import java.sql.SQLException;
import java.sql.Timestamp;

/** Login con contraseña + PIN (MFA), emisión y validación del token, revocación y registro de llave pública. */
public final class ServicioAutenticacion {

    private static final int MAXIMO_INTENTOS = 5;
    private static final long BLOQUEO_MS = 15 * 60 * 1000L;
    /** Se verifica contra este hash cuando el usuario no existe, para que el tiempo de respuesta no lo delate. */
    private static final String HASH_FICTICIO = HashSecreto.generar("usuario-inexistente".toCharArray());

    private final RepositorioUsuarios usuarios;
    private final RepositorioTokensRevocados revocados;
    private final TokenAcceso tokens;
    private final BitacoraSeguridad bitacora;

    public ServicioAutenticacion(RepositorioUsuarios usuarios, RepositorioTokensRevocados revocados,
                                 TokenAcceso tokens, BitacoraSeguridad bitacora) {
        this.usuarios = usuarios;
        this.revocados = revocados;
        this.tokens = tokens;
        this.bitacora = bitacora;
    }

    /** LOGIN: usuario, contrasena, pin. */
    public Mensaje iniciarSesion(Mensaje peticion, String ip) throws SQLException {
        NombreUsuario nombre = new NombreUsuario(peticion.texto("usuario"));
        try (SecretoDeUnSoloUso contrasena = SecretoDeUnSoloUso.contrasena(peticion.secreto("contrasena"));
             SecretoDeUnSoloUso pin = SecretoDeUnSoloUso.pin(peticion.secreto("pin"))) {
            long ahora = System.currentTimeMillis();
            UsuarioRegistrado usuario = usuarios.buscarPorNombre(nombre);
            if (usuario == null || !usuario.activo()) {
                HashSecreto.verificar(contrasena.leer(), HASH_FICTICIO);
                throw credencialesInvalidas(usuario == null ? "usuario inexistente" : "cuenta inactiva");
            }
            if (usuario.bloqueadoEn(ahora)) {
                throw new ExcepcionSeguridad("Cuenta bloqueada temporalmente por intentos fallidos",
                        "intento de login sobre cuenta bloqueada");
            }
            boolean contrasenaCorrecta = HashSecreto.verificar(contrasena.leer(), usuario.hashContrasena());
            boolean pinCorrecto = HashSecreto.verificar(pin.leer(), usuario.hashPin());
            if (!contrasenaCorrecta || !pinCorrecto) {
                usuarios.registrarIntentoFallido(usuario.id(), MAXIMO_INTENTOS, new Timestamp(ahora + BLOQUEO_MS));
                throw credencialesInvalidas(contrasenaCorrecta ? "PIN/MFA incorrecto" : "contraseña incorrecta");
            }
            usuarios.reiniciarIntentos(usuario.id());
            ReclamosToken token = tokens.emitir(usuario.id(), usuario.nombre(), usuario.rol(), ahora);
            bitacora.registrar(usuario.id(), nombre.valor(), "LOGIN", BitacoraSeguridad.EXITO,
                    "sesión " + token.jti() + " rol " + usuario.rol(), ip);
            return Mensaje.ok()
                    .poner("token", token.token())
                    .poner("rol", usuario.rol().name())
                    .poner("expira", token.expira())
                    .poner("llaveRegistrada", usuario.llavePublica() == null ? "NO" : "SI");
        }
    }

    /** Verifica firma, expiración y revocación del token, y que el usuario siga activo con el mismo rol. */
    public Sesion validarToken(String token, String ip) throws SQLException {
        ReclamosToken reclamos = tokens.verificar(token, System.currentTimeMillis());
        if (revocados.estaRevocado(reclamos.jti())) {
            throw new ExcepcionSeguridad("Token de acceso inválido", "token revocado " + reclamos.jti());
        }
        UsuarioRegistrado usuario = usuarios.buscarPorId(reclamos.idUsuario());
        if (usuario == null || !usuario.activo() || usuario.rol() != reclamos.rol()
                || !usuario.nombre().equals(reclamos.usuario())) {
            throw new ExcepcionSeguridad("Token de acceso inválido", "el token no corresponde a un usuario vigente");
        }
        return new Sesion(usuario.id(), usuario.nombre(), usuario.rol(), reclamos.jti(), reclamos.expira(), ip);
    }

    /** Segundo factor que se pide de nuevo al autorizar o rechazar una orden. */
    public void verificarPin(Sesion sesion, SecretoDeUnSoloUso pin) throws SQLException {
        long ahora = System.currentTimeMillis();
        UsuarioRegistrado usuario = usuarios.buscarPorId(sesion.idUsuario());
        if (usuario == null || usuario.bloqueadoEn(ahora)) {
            throw new ExcepcionSeguridad("Cuenta bloqueada temporalmente por intentos fallidos",
                    "MFA sobre cuenta bloqueada");
        }
        if (!HashSecreto.verificar(pin.leer(), usuario.hashPin())) {
            usuarios.registrarIntentoFallido(usuario.id(), MAXIMO_INTENTOS, new Timestamp(ahora + BLOQUEO_MS));
            throw new ExcepcionSeguridad("PIN/MFA incorrecto", "segundo factor incorrecto al decidir una orden");
        }
    }

    /** LOGOUT: el jti entra a tokens_revocados y ya no sirve aunque no haya expirado. */
    public Mensaje cerrarSesion(Sesion sesion) throws SQLException {
        revocados.revocar(sesion.jti(), sesion.idUsuario(), sesion.expira(), "LOGOUT");
        bitacora.registrar(sesion.idUsuario(), sesion.usuario().valor(), "LOGOUT", BitacoraSeguridad.EXITO,
                "token revocado " + sesion.jti(), sesion.ip());
        return Mensaje.ok();
    }

    /** REGISTRAR_LLAVE: llavePublica (X.509 Base64). Solo se acepta la primera vez. */
    public Mensaje registrarLlave(Sesion sesion, Mensaje peticion) throws SQLException {
        LlavePublicaRsa llave = new LlavePublicaRsa(peticion.texto("llavePublica"));
        if (!usuarios.guardarLlaveSiNoExiste(sesion.idUsuario(), llave.base64())) {
            throw new ExcepcionSeguridad("El usuario ya tiene una llave pública registrada",
                    "intento de reemplazar la llave pública");
        }
        bitacora.registrar(sesion.idUsuario(), sesion.usuario().valor(), "REGISTRAR_LLAVE", BitacoraSeguridad.EXITO,
                "llave RSA registrada", sesion.ip());
        return Mensaje.ok();
    }

    private static ExcepcionSeguridad credencialesInvalidas(String detalle) {
        return new ExcepcionSeguridad("Credenciales inválidas", detalle);
    }
}
