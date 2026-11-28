# Stealth Oper module for unrealircd

I am sure some of you remember that older Unrealircd versions used to have this +I mode 
for net admins and opers to hide themselves in the channels and irc network.     

It uses X mode as default because the newer Unrealircd 6.x have I mode for different thing.    

have fun hiding yourself from your users lol.  

you just need to copy stealthoper.c into src/modules/third  
you have to make then make install  
then add this line in unrealircd.conf  
loadmodule "third/stealthoper";  

then rehash the conf 


this module is working on Unrealircd 6.x versions.   
It may work on the future Unrealircd versions.  





