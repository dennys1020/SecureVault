package securevault.cliente.servicio;

import java.io.IOException;
import java.util.Arrays;

import securevault.comun.AccionPermitida;
import securevault.comun.CampoMensaje;
import securevault.comun.Mensaje;
import securevault.comun.Rol;
import securevault.comun.ValidacionExcepcion;

public final class SesionCliente implements AutoCloseable {

    private static final int LONGITUD_VACIA = 0;
    private static final byte BYTE_CERO = 0;
    private static final String TOKEN_VACIO = "El servidor devolvió un token vacío.";
    private static final String SESION_TERMINADA = "La sesión terminó. Vuelve a iniciar sesión.";

    private final String nombreUsuario;
    private final Rol rol;
    private final byte[] token;
    private long expiraEn;
    private boolean tieneLlaveRegistrada;
    private boolean estaCerrada;

    SesionCliente(String nombreUsuario, Rol rol, byte[] token) {
        if (token.length == LONGITUD_VACIA) {
            throw new ValidacionExcepcion(TOKEN_VACIO);
        }
        this.nombreUsuario = nombreUsuario;
        this.rol = rol;
        this.token = token;
    }

    public String getNombreUsuario() {
        return nombreUsuario;
    }

    public Rol getRol() {
        return rol;
    }

    public synchronized boolean tieneLlaveRegistrada() {
        return tieneLlaveRegistrada;
    }

    public synchronized void cerrarSesion() throws IOException {
        try {
            solicitar(AccionPermitida.LOGOUT, new Mensaje()).limpiar();
        } finally {
            close();
        }
    }

    @Override
    public synchronized void close() {
        Arrays.fill(token, BYTE_CERO);
        estaCerrada = true;
    }

    synchronized void setExpiraEn(long expiraEn) {
        this.expiraEn = expiraEn;
    }

    synchronized void setLlaveRegistrada(boolean tieneLlaveRegistrada) {
        this.tieneLlaveRegistrada = tieneLlaveRegistrada;
    }

    synchronized Mensaje solicitar(AccionPermitida accion, Mensaje peticion) throws IOException {
        try {
            if (estaCerrada || System.currentTimeMillis() >= expiraEn) {
                throw new ValidacionExcepcion(SESION_TERMINADA);
            }
            peticion.ponerBytes(CampoMensaje.TOKEN, token);
            return AccesoProxyServicio.enviar(accion, peticion);
        } finally {
            peticion.limpiar();
        }
    }
}
