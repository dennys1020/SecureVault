package securevault.nucleo.servicio;

import java.sql.Timestamp;
import java.util.Optional;

import securevault.comun.CampoMensaje;
import securevault.comun.Mensaje;
import securevault.comun.NombreUsuario;
import securevault.comun.ViolacionSeguridadExcepcion;
import securevault.nucleo.dominio.LlavePublicaRsa;
import securevault.nucleo.dominio.ReclamosToken;
import securevault.nucleo.dominio.RegistroBitacora;
import securevault.nucleo.dominio.SecretoDeUnSoloUso;
import securevault.nucleo.dominio.Sesion;
import securevault.nucleo.dominio.TokenRevocado;
import securevault.nucleo.dominio.UsuarioRegistrado;
import securevault.nucleo.excepcion.OperacionExcepcion;
import securevault.nucleo.repositorio.BitacoraSeguridadRepositorio;
import securevault.nucleo.repositorio.RegistroRepositorios;
import securevault.nucleo.repositorio.TokenRevocadoRepositorio;
import securevault.nucleo.repositorio.UsuarioRepositorio;
import securevault.nucleo.seguridad.HashSecreto;
import securevault.nucleo.seguridad.TokenAccesoServicio;

public final class AutenticacionServicio {

    private static final int INTENTOS_MAXIMOS = 5;
    private static final long MILISEGUNDOS_BLOQUEO = 15 * 60 * 1000L;
    private static final String HASH_FICTICIO = HashSecreto.hash("usuario-inexistente".toCharArray());
    private static final String ACCION_LOGIN = "LOGIN";
    private static final String ACCION_LOGOUT = "LOGOUT";
    private static final String ACCION_REGISTRAR_LLAVE = "REGISTRAR_LLAVE";
    private static final String CREDENCIALES_INVALIDAS = "Credenciales inválidas";
    private static final String USUARIO_DESCONOCIDO = "usuario inexistente";
    private static final String CUENTA_INACTIVA = "cuenta inactiva";
    private static final String CUENTA_BLOQUEADA = "Cuenta bloqueada temporalmente por intentos fallidos";
    private static final String LOGIN_EN_CUENTA_BLOQUEADA = "intento de login sobre cuenta bloqueada";
    private static final String PIN_INCORRECTO = "PIN/MFA incorrecto";
    private static final String CONTRASENA_INCORRECTA = "contraseña incorrecta";
    private static final String DETALLE_SESION = "sesión %s rol %s";
    private static final String TOKEN_INVALIDO = "Token de acceso inválido";
    private static final String TOKEN_REVOCADO = "token revocado ";
    private static final String TOKEN_SIN_USUARIO = "el token no corresponde a un usuario vigente";
    private static final String MFA_EN_CUENTA_BLOQUEADA = "MFA sobre cuenta bloqueada";
    private static final String SEGUNDO_FACTOR_INCORRECTO = "segundo factor incorrecto al decidir una orden";
    private static final String DETALLE_REVOCADO = "token revocado ";
    private static final String LLAVE_YA_REGISTRADA = "El usuario ya tiene una llave pública registrada";
    private static final String INTENTO_REEMPLAZO_LLAVE = "intento de reemplazar la llave pública";
    private static final String LLAVE_REGISTRADA = "llave RSA registrada";

    private final UsuarioRepositorio usuarioRepositorio;
    private final TokenRevocadoRepositorio tokenRevocadoRepositorio;
    private final BitacoraSeguridadRepositorio bitacoraSeguridadRepositorio;
    private final TokenAccesoServicio tokenAccesoServicio;

    public AutenticacionServicio(RegistroRepositorios registroRepositorios, TokenAccesoServicio tokenAccesoServicio) {
        this.usuarioRepositorio = registroRepositorios.getUsuarioRepositorio();
        this.tokenRevocadoRepositorio = registroRepositorios.getTokenRevocadoRepositorio();
        this.bitacoraSeguridadRepositorio = registroRepositorios.getBitacoraSeguridadRepositorio();
        this.tokenAccesoServicio = tokenAccesoServicio;
    }

    public Mensaje iniciarSesion(Mensaje peticion, String ipOrigen) throws OperacionExcepcion {
        NombreUsuario nombreUsuario = new NombreUsuario(peticion.getTexto(CampoMensaje.USUARIO));
        try (SecretoDeUnSoloUso contrasena =
                SecretoDeUnSoloUso.deContrasena(peticion.getSecreto(CampoMensaje.CONTRASENA));
                SecretoDeUnSoloUso pin = SecretoDeUnSoloUso.dePin(peticion.getSecreto(CampoMensaje.PIN))) {
            long ahora = System.currentTimeMillis();
            UsuarioRegistrado usuario = buscarUsuarioActivo(nombreUsuario, contrasena);
            if (usuario.estaBloqueadoEn(ahora)) {
                throw new ViolacionSeguridadExcepcion(CUENTA_BLOQUEADA, LOGIN_EN_CUENTA_BLOQUEADA);
            }
            boolean esContrasenaCorrecta = HashSecreto.verificar(contrasena.leer(), usuario.getHashContrasena());
            boolean esPinCorrecto = HashSecreto.verificar(pin.leer(), usuario.getHashPin());
            if (!esContrasenaCorrecta || !esPinCorrecto) {
                registrarIntentoFallido(usuario, ahora);
                throw construirCredencialesInvalidas(esContrasenaCorrecta ? PIN_INCORRECTO : CONTRASENA_INCORRECTA);
            }
            usuarioRepositorio.reiniciarIntentosFallidos(usuario.getId());
            return construirRespuestaLogin(usuario, ipOrigen, ahora);
        }
    }

    public Sesion validarToken(String token, String ipOrigen) throws OperacionExcepcion {
        ReclamosToken reclamos = tokenAccesoServicio.verificarToken(token, System.currentTimeMillis());
        if (tokenRevocadoRepositorio.estaRevocado(reclamos.getIdToken())) {
            throw new ViolacionSeguridadExcepcion(TOKEN_INVALIDO, TOKEN_REVOCADO + reclamos.getIdToken());
        }
        Optional<UsuarioRegistrado> usuarioEncontrado = usuarioRepositorio.buscarPorId(reclamos.getIdUsuario());
        if (!usuarioEncontrado.isPresent() || !coincidenReclamos(usuarioEncontrado.get(), reclamos)) {
            throw new ViolacionSeguridadExcepcion(TOKEN_INVALIDO, TOKEN_SIN_USUARIO);
        }
        Sesion sesion = new Sesion();
        sesion.setIdUsuario(usuarioEncontrado.get().getId());
        sesion.setNombreUsuario(usuarioEncontrado.get().getNombreUsuario());
        sesion.setRol(usuarioEncontrado.get().getRol());
        sesion.setIdToken(reclamos.getIdToken());
        sesion.setExpiraEn(reclamos.getExpiraEn());
        sesion.setIpOrigen(ipOrigen);
        return sesion;
    }

    public void verificarPin(Sesion sesion, SecretoDeUnSoloUso pin) throws OperacionExcepcion {
        long ahora = System.currentTimeMillis();
        Optional<UsuarioRegistrado> usuarioEncontrado = usuarioRepositorio.buscarPorId(sesion.getIdUsuario());
        if (!usuarioEncontrado.isPresent() || usuarioEncontrado.get().estaBloqueadoEn(ahora)) {
            throw new ViolacionSeguridadExcepcion(CUENTA_BLOQUEADA, MFA_EN_CUENTA_BLOQUEADA);
        }
        if (!HashSecreto.verificar(pin.leer(), usuarioEncontrado.get().getHashPin())) {
            registrarIntentoFallido(usuarioEncontrado.get(), ahora);
            throw new ViolacionSeguridadExcepcion(PIN_INCORRECTO, SEGUNDO_FACTOR_INCORRECTO);
        }
    }

    public Mensaje cerrarSesion(Sesion sesion) throws OperacionExcepcion {
        TokenRevocado tokenRevocado = new TokenRevocado();
        tokenRevocado.setIdToken(sesion.getIdToken());
        tokenRevocado.setIdUsuario(sesion.getIdUsuario());
        tokenRevocado.setExpiraEn(sesion.getExpiraEn());
        tokenRevocado.setMotivo(ACCION_LOGOUT);
        tokenRevocadoRepositorio.revocarToken(tokenRevocado);
        bitacoraSeguridadRepositorio.registrarEvento(
                RegistroBitacora.paraSesion(sesion, ACCION_LOGOUT, DETALLE_REVOCADO + sesion.getIdToken()));
        return Mensaje.correcto();
    }

    public Mensaje registrarLlavePublica(Sesion sesion, Mensaje peticion) throws OperacionExcepcion {
        LlavePublicaRsa llavePublica = new LlavePublicaRsa(peticion.getTexto(CampoMensaje.LLAVE_PUBLICA));
        if (!usuarioRepositorio.guardarLlavePublicaSiFalta(sesion.getIdUsuario(), llavePublica.aBase64())) {
            throw new ViolacionSeguridadExcepcion(LLAVE_YA_REGISTRADA, INTENTO_REEMPLAZO_LLAVE);
        }
        bitacoraSeguridadRepositorio.registrarEvento(RegistroBitacora.paraSesion(sesion, ACCION_REGISTRAR_LLAVE,
                LLAVE_REGISTRADA));
        return Mensaje.correcto();
    }

    private UsuarioRegistrado buscarUsuarioActivo(NombreUsuario nombreUsuario,
            SecretoDeUnSoloUso contrasena) throws OperacionExcepcion {
        Optional<UsuarioRegistrado> usuarioEncontrado = usuarioRepositorio.buscarPorNombreUsuario(nombreUsuario);
        if (!usuarioEncontrado.isPresent() || !usuarioEncontrado.get().esActivo()) {
            HashSecreto.verificar(contrasena.leer(), HASH_FICTICIO);
            throw construirCredencialesInvalidas(usuarioEncontrado.isPresent() ? CUENTA_INACTIVA : USUARIO_DESCONOCIDO);
        }
        return usuarioEncontrado.get();
    }

    private Mensaje construirRespuestaLogin(UsuarioRegistrado usuario, String ipOrigen,
            long ahora) throws OperacionExcepcion {
        ReclamosToken reclamos = tokenAccesoServicio.emitirToken(usuario, ahora);
        RegistroBitacora registro = RegistroBitacora.paraAnonimo(ACCION_LOGIN,
                String.format(DETALLE_SESION, reclamos.getIdToken(), usuario.getRol().getCodigo()), ipOrigen);
        registro.setIdUsuario(usuario.getId());
        registro.setNombreUsuario(usuario.getNombreUsuario().getValor());
        registro.setResultado(RegistroBitacora.RESULTADO_EXITO);
        bitacoraSeguridadRepositorio.registrarEvento(registro);
        return Mensaje.correcto()
                .poner(CampoMensaje.TOKEN, reclamos.getToken())
                .poner(CampoMensaje.ROL, usuario.getRol().getCodigo())
                .poner(CampoMensaje.EXPIRA, reclamos.getExpiraEn())
                .poner(CampoMensaje.TIENE_LLAVE_REGISTRADA, CampoMensaje.desdeBooleano(usuario.tieneLlavePublica()));
    }

    private void registrarIntentoFallido(UsuarioRegistrado usuario, long ahora) throws OperacionExcepcion {
        usuarioRepositorio.registrarIntentoFallido(usuario.getId(), INTENTOS_MAXIMOS,
                new Timestamp(ahora + MILISEGUNDOS_BLOQUEO));
    }

    private static boolean coincidenReclamos(UsuarioRegistrado usuario, ReclamosToken reclamos) {
        boolean tieneMismoRol = usuario.getRol() == reclamos.getRol();
        return usuario.esActivo() && tieneMismoRol && usuario.getNombreUsuario().equals(reclamos.getNombreUsuario());
    }

    private static ViolacionSeguridadExcepcion construirCredencialesInvalidas(String detalleInterno) {
        return new ViolacionSeguridadExcepcion(CREDENCIALES_INVALIDAS, detalleInterno);
    }
}
