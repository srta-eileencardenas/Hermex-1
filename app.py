#Importacion de los modulos necesarios de Flask
from flask import Flask, render_template, request, redirect, url_for, flash, session

#Extension para conectar Flask con MySQL
from flask_mysqldb import MySQL 
import MySQLdb.cursors
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os

import secrets
from datetime import datetime, timedelta
import smtplib
from email.mime.text import MIMEText 

#Funcion para generar token de recuperacion
def generar_token(email):
    token =secrets.token_urlsafe(32)
    expiry = datetime.now() + timedelta(hours=1)
    cur = mysql.connection.cursor()
    cur.execute("UPDATE usuarios Set reset_token= %s, token_expiry = %s WHERE username = %s", (token, expiry,email))
    mysql.connection.commit()
    cur.close ()
    return token

#Funcion para enviar correo con el enlace de recuperacion

def enviar_correo_reset(email,token):
    enlace = url_for('reset', token = token, _external=True)
    cuerpo = f""" Hola, Recibimos una solicitud para restablecer la contraseña de tu cuenta. Si fuiste tú, haz clic en el siguiente enlace para crear una nueva contraseña:
    {enlace}
    Este enlace es válido por 1 hora.
    Si no solicitaste este cambio, simplemente ignora este mensaje y tu contraseña actual seguirá funcionando. Gracias, El equipo de Minigestion. """
    
    remitente ='minigestionsecurelogin@gmail.com'
    clave = 'eryj ixyu aojx jgvl'
    mensaje = MIMEText(cuerpo)
    mensaje['Subject'] = 'Recuperar contraseña'
    mensaje['From']= 'minigestionsecurelogin@gmail.com'
    mensaje['To'] = email 

    server = smtplib.SMTP('smtp.gmail.com', 587)
    server.starttls()
    server.login(remitente,clave)
    server.sendmail(remitente,email,mensaje.as_string())
    server.quit()

#Crear una instancia de la aplicacion Flask
#'__name__' le dice a flask que este archivo es el punto de entrada

app = Flask(__name__)
app.secret_key = 'clave_secreta'
#configuracion para conectarse a la base de datos local de XAMPP
app.config ['MYSQL_HOST'] = 'localhost' #Servidor de base de datos (localhost)
app.config ['MYSQL_USER'] = 'root' #Usuario por defecto de Phpmyadmin
app.config ['MYSQL_PASSWORD'] = '' #se deja vacio si no se tiene contraseña
app.config ['MYSQL_DB'] = 'empresa' #nombre de la base de datos con login y roles

#inicia la conexion con MySQL
mysql =MySQL(app)


#Define la ruta principal de la pagina web (homepage)
@app.route('/') #Cuando se visita '/' se ejecuta la funcion de index
def index ():
    #Se usa render_template para mostrar el archivo 'index.html'
    #Este archivo debe estar en la carpeta de templates
    return render_template ('index.html')

@app.route('/login', methods = ['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form ['username']
        password_ingresada = request.form ['password']

        cur = mysql.connection.cursor()
        cur.execute("""
        SELECT u.idUsuario, u.nombre, u.password, r.nombreRol
        FROM usuarios u
        JOIN usuario_rol ur ON u.idUsuario= ur.idUsuario
        JOIN roles r ON ur.idRol = r.idRol
        WHERE u.username = %s
        """, (username,))
        
        usuario = cur.fetchone()

        if usuario and check_password_hash(usuario[2], password_ingresada):
            session ['usuario'] = usuario[1]
            session ['rol'] = usuario[3]
            flash(f"¡Bienvenido {usuario[1]}!")
            
            cur.execute("""
            INSERT INTO registro_login (idUsuario, fecha)
            VALUES (%s, NOW())
            """, (usuario[0],))
            mysql.connection.commit()

            cur.close()

            if usuario[3] == 'Admin':
                return redirect (url_for('dashboard'))
            elif usuario[3] == 'Usuario':
                return redirect(url_for('index'))
            else:
                flash("Rol de usuario no reconocido")
            return redirect (url_for('login'))
        else:
            flash("Usuario o contraseña incorrecta")

    return render_template('login.html')

@app.route('/logout')
def logout(): 
    session.clear()
    flash("Has cerrado sesión")
    return redirect(url_for('login'))
 
@app.route('/registro', methods=['GET', 'POST'])
def registro():
    if request.method == 'POST':
        nombre = request.form['nombre']
        apellido = request.form['apellido']
        username = request.form['username']
        password = request.form['password']
        hash = generate_password_hash(password)

        cur = mysql.connection.cursor()
        try:
            cur.execute("""INSERT INTO usuarios (nombre, apellido, username, password) VALUES (%s, %s, %s, %s)""",
                        (nombre, apellido, username, hash))
            mysql.connection.commit()

            cur.execute("SELECT idUsuario FROM usuarios WHERE username =%s", (username,))
            nuevo_usuario = cur.fetchone()

            cur.execute("INSERT INTO usuario_rol(idUsuario, idRol) VALUES (%s,%s)",(nuevo_usuario[0], 2))
            mysql.connection.commit()

            flash("Usuario registrado exitosamente")
            return redirect(url_for('login'))
        except Exception as e:
            mysql.connection.rollback()
            flash(f"Error al registrar: {e}")

        finally:
            cur.close()

    return render_template('registro.html')

#Ruta para recuperar la contraseña
@app.route('/forgot',methods=['GET', 'POST'])
def forgot():
    if request.method == 'POST':
        email = request.form['email']

        cur = mysql.connection.cursor()
        cur.execute("SELECT idUsuario FROM usuarios WHERE username = %s", (email))
        existe = cur.fetchone()
        cur.close()

        if not existe:
            flash("Este correo no esta registrado")
            return redirect(url_for('forgot'))

        token = generar_token(email)
        enviar_correo_reset(email,token)

        flash ("Se ha enviado un correo para restablecer tu contraseña")
        return redirect(url_for('login'))
    return render_template('forgot.html')

#Ruta para completar la recuperacion de la contraseña
@app.route('/reset/<token>', methods =['GET', 'POST'])
def reset (token):
    cur = mysql.connection.cursor()
    cur.execute("SELECT idUsuario, token_expiry FROM usuarios WHERE reset_token = %s", (token,))
    usuario = cur.fetchone()
    cur.close()

    if not usuario or datetime.now() >usuario[1]:
        flash ("Token invalido o expirado.")
        return redirect(url_for('forgot'))

    if request.method == 'POST':
            nuevo_password = request.form ['password']
            hash_nueva = generate_password_hash(nuevo_password)

            cur = mysql.connection.cursor()
            cur.execute("UPDATE usuarios SET password=%s, reset_token = NULL, token_expiry = NULL WHERE idUsuario=%s", (hash_nueva, usuario[0]))
            mysql.connection.commit()
            cur.close()

            flash ("Tu contraseña ha sido actualizada")
            return redirect(url_for('login'))

    return render_template('reset.html')

#Dashboard

@app.route('/dashboard')
def dashboard():
    # 1. VERIFICACIÓN DE SESIÓN (CORREGIDA)
    if 'usuario' not in session:
        # Esto es un mensaje de error real, no una consulta SQL.
        flash("Acceso denegado. Por favor, inicia sesión.") 
        return redirect(url_for('login'))
    
    cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    
    # 2. CONSULTA SQL CORREGIDA: Usando JOINs para obtener el nombre del rol (nombreRol) y su ID (idRol).
    # Ahora la variable 'usuarios' contendrá la columna 'nombreRol' y 'idRol'.
    cursor.execute(""" 
        SELECT 
            u.idUsuario, 
            u.nombre, 
            u.apellido, 
            u.username, 
            r.nombreRol, 
            r.idRol        
        FROM usuarios u
        LEFT JOIN usuario_rol ur ON u.idUsuario = ur.idUsuario
        LEFT JOIN roles r ON ur.idRol = r.idRol
    """)
    
    usuarios = cursor.fetchall()
    cursor.close()
    
    return render_template('dashboard.html', usuarios=usuarios)


#Editar usuario
@app.route('/actualizar/<int:id>', methods=['POST'])
def actualizar(id):
    nombre = request.form['nombre']
    apellido = request.form['apellido']
    correo = request.form['correo']
    rol = request.form['rol']

    cursor = mysql.connection.cursor()
    cursor.execute("""UPDATE usuarios SET nombre=%s, apellido=%s, username=%s WHERE idUsuario=%s""", (nombre, apellido, correo, id))
    cursor.execute("SELECT * FROM usuario_rol WHERE idUsuario=%s", (id,))
    existe = cursor.fetchone()

    if existe:
        cursor.execute("UPDATE usuario_rol SET idRol=%s WHERE idUsuario=%s",(rol,id))
    else:
        cursor.execute("INSERT INTO usuario_rol(idUsuario, idRol) VALUES (%s, %s)", (id,rol))
    mysql.connection.commit()
    cursor.close()

    return redirect(url_for('dashboard'))

#Eliminar usuario

@app.route('/eliminar/<int:id>')
def eliminar(id):
    cursor = mysql.connection.cursor()
    cursor.execute('DELETE FROM usuarios WHERE idUsuario=%s',(id,))
    mysql.connection.commit()
    cursor.close()
    flash("Usuario eliminado exitosamente")
    return redirect(url_for('dashboard'))

@app.route('/inventario')
def inventario():
    if 'rol' not in session or session['rol'] != 'Admin':
        flash("Acceso no autorizado")
        return redirect(url_for('login'))
    
    cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("SELECT * FROM productos")
    productos = cursor.fetchall()
    cursor.close()
    return render_template('inventario.html', productos=productos)

@app.route('/agregar_producto', methods=['GET', 'POST'])
def agregar_producto():
    if 'rol' not in session or session['rol'] != 'Admin':
        flash("Acceso no autorizado")
        return redirect(url_for('login'))  
    if request.method == 'POST':
        nombre =request.form['nombre']
        descripcion =request.form['descripcion']
        precio =request.form['precio']
        cantidad =request.form['cantidad']
        imagen =request.files['imagen']

        filename = secure_filename(imagen.filename)
        imagen.save(os.path.join('static/uploads', filename))

        cursor = mysql.connection.cursor()
        cursor.execute("""
            INSERT INTO productos (nombre_producto, descripcion, precio, cantidad, imagen)
            VALUES (%s, %s, %s, %s, %s)
        """,(nombre, descripcion,precio,cantidad,filename))
        mysql.connection.commit()
        cursor.close()

        flash("Producto agregado correctamente")
        return redirect(url_for('inventario'))
    return render_template('agregar_producto.html')

@app.route('/actualizar_producto/<int:id>', methods=['GET', 'POST'])
def actualizar_producto(id):
       
    nombre = request.form['nombre']
    descripcion = request.form['descripcion']
    cantidad = request.form['cantidad']
    precio = request.form['precio']
    imagen = request.files ['imagen']

    cursor = mysql.connection.cursor()

    if imagen and imagen.filename != '':
        filename = secure_filename(imagen.filename)
        imagen.save(os.path.join('static/uploads', filename))
        
        cursor.execute("""
            UPDATE productos SET nombre_producto = %s, 
                    descripcion = %s, 
                    cantidad = %s, 
                    precio = %s 
                WHERE idProducto = %s
            """,  (nombre, descripcion, cantidad, precio,  filename, id) )                 
    else:
        cursor.execute("""
        UPDATE productos SET nombre_producto=%s, 
                    descripcion=%s, 
                    cantidad=%s,
                    precio=%s 
                WHERE idProducto=%s
                """,  (nombre, descripcion, cantidad, precio,id))
        
    mysql.connection.commit()
    cursor.close()
    flash("Producto actualizado con éxito")
    return redirect(url_for('inventario'))
#Este bloque se ejecuta solo si ejecutamos el archivo directamente
# Ideal para verificar en un desarrollo local
if __name__ == '__main__':
    #'debug = True' permite ver errores detallados y actualiza la app automaticamente al modificar el codigo
    app.run(port=5000, debug=True)