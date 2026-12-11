package securevault.cliente.dominio;

import java.nio.file.Path;

public final class BorradorOrden {

    private String monto;
    private String beneficiario;
    private String descripcion;
    private Path rutaRespaldo;

    public BorradorOrden() {
    }

    public String getMonto() {
        return monto;
    }

    public void setMonto(String monto) {
        this.monto = monto;
    }

    public String getBeneficiario() {
        return beneficiario;
    }

    public void setBeneficiario(String beneficiario) {
        this.beneficiario = beneficiario;
    }

    public String getDescripcion() {
        return descripcion;
    }

    public void setDescripcion(String descripcion) {
        this.descripcion = descripcion;
    }

    public Path getRutaRespaldo() {
        return rutaRespaldo;
    }

    public void setRutaRespaldo(Path rutaRespaldo) {
        this.rutaRespaldo = rutaRespaldo;
    }
}
