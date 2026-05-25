/***********************************************************
 *
 * eping.h - Header file describing EPING header and other
 *				macros used by eping applications.
 *
 *
 * Jay Manamperi <rohan.manamperi@gmail.com>
 *
 ***********************************************************/

#define DEFPORT 19961224	/* Default eping port number identifying the
							 * eping header */
#define PACKMAX 1024		/* ICMP Echo packet maximum (safe) length */
#define USERMAX 10			/* Maximum username length */
#define PASSMAX 10			/* Maximum password length */

/* EPING header. EPING packets use the data area of an ICMP ECHO request
 * packet to 'hide' commands and pass through a fire-wall that does not
 * allow any other packets to pass through.
 *
 * See also the remarks at the beginning of eping.c and epingd.c.
 */
struct epinghdr
{
	unsigned long port;
	char user[USERMAX];
	char passwd[PASSMAX];
};

/* Final ICMP packet consists of:
 *	ICMP header + EPING header + null terminated command
 *
 * The space available for the command depends on the sizes of the
 * other things as the following definition shows:
 */
#define COMDMAX (PACKMAX - (ICMP_MINLEN + sizeof(struct epinghdr)))

/* Perhaps due to a bug, SunOS 4.1.4 does not pass ICMP_ECHO request
 * packets to user programs through a raw ICMP socket, though it
 * sends ICMP_ECHOREPLY's to them. Since this was developed on a SunOS
 * system, the only way it could be tested was by listening to
 * ICMP_ECHOREPLY packets, and runing 'eping' from the same machine!
 *
 * The following should switch the definitions of ICMP_ECHO and
 * ICMP_ECHOREPLY.
 */
#ifdef SUNOS
#undef ICMP_ECHO
#undef ICMP_ECHOREPLY
#define ICMP_ECHO 0
#define ICMP_ECHOREPLY 8
#endif
