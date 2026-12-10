package securevault.cliente.red;

import java.io.IOException;
import java.util.Arrays;

import securevault.cliente.modelo.RolCliente;
import securevault.comun.AccionPermitida;
import securevault.comun.ExcepcionValidacion;
import securevault.comun.Mensaje;

public final class SesionCliente implements AutoCloseable {
    private final String usuario;
    private final RolCliente rol;
    private final byte[] token;
    private final long expira;
    private boolean llaveRegistrada;
    private boolean cerrada;

    SesionCliente(String usuario, RolCliente rol, byte[] token, long expira,
                  boolean llaveRegistrada) {
        if (token.length == 0) {
            throw new ExcepcionValidacion("El servidor devolvió un token vacío.");
        }
        this.usuario = usuario;
        this.rol = rol;
        this.token = token;
        this.expira = expira;
        this.llaveRegistrada = llaveRegistrada;
    }

    public String getUsuario() {
        return usuario;
    }

    public RolCliente getRol() {
        return rol;
    }

    public synchronized boolean tieneLlaveRegistrada() {
        return llaveRegistrada;
    }

    synchronized void marcarLlaveRegistrada() {
        llaveRegistrada = true;
    }

    synchronized Mensaje solicitar(AccionPermitida accion, Mensaje peticion)
            throws IOException {
        try {
            if (cerrada || System.currentTimeMillis() >= expira) {
                throw new ExcepcionValidacion(
                        "La sesión terminó. Vuelve a iniciar sesión.");
            }
            peticion.ponerBytes("token", token);
            return AccesoProxy.enviar(accion, peticion);
        } finally {
            peticion.limpiar();
        }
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
        Arrays.fill(token, (byte) 0);
        cerrada = true;
    }
}
