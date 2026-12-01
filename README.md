# Stealth Oper module for unrealircd

I am sure some of you remember that older Unrealircd versions used to have this +I mode 
for net admins and opers to hide themselves in the channels and irc network.     

It uses X mode as default because the newer Unrealircd 6.x have I mode for different thing.    

have fun hiding yourself from your users lol.  

this module will not let you message and will show missing nick on whois and will not show you on irc network.   

you just need to copy stealthoper.c into src/modules/third  
you have to make then make install  
then add this line in unrealircd.conf  
loadmodule "third/stealthoper";  

then rehash the conf 

this module is working on Unrealircd 6.x versions.   
It may work on the future Unrealircd versions.  

NOTE: this is more restrictive module than the one at https://github.com/thibaultg78/unrealircd-invisibility   
if you want to be able to message use that module at https://github.com/thibaultg78/unrealircd-invisibility    
but it will "unhide" you.  also that module will let users whois you.   

I learned about that module at https://github.com/thibaultg78/unrealircd-invisibility after I created this module.   



 





